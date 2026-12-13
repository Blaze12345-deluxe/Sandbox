//! Child processes, argument forwarding and launch behaviour.

mod common;

use common::*;

#[test]
fn child_processes_inherit_the_restrictions() {
    if skip_if_unsupported("child_processes_inherit_the_restrictions") {
        return;
    }
    let env = TestEnv::new("children");
    let output = env.run_sh(&format!(
        "sh -c 'cat {}' 2>&1; \
         sh -c 'sh -c \"cat /workspace/README.md\"' 2>&1; \
         echo children-done",
        env.ssh_key.display()
    ));
    assert_contains(&output, "No such file or directory");
    assert_contains(&output, "readme");
    assert_contains(&output, "children-done");
    assert_not_contains(&output, "SSH-PRIVATE-KEY");
}

#[test]
fn arguments_are_forwarded_exactly() {
    if skip_if_unsupported("arguments_are_forwarded_exactly") {
        return;
    }
    let env = TestEnv::new("argv");
    let output = env.run(&[
        "sh",
        "-c",
        "printf '<%s>\\n' \"$@\"",
        "sh",
        "--flag",
        "with space",
        "",
        "--",
        "-x",
    ]);
    assert_succeeded(&output, "argument forwarding");
    assert_contains(&output, "<--flag>");
    assert_contains(&output, "<with space>");
    assert_contains(&output, "<-->");
    assert_contains(&output, "<-x>");
}

#[test]
fn separator_passes_command_arguments_through() {
    if skip_if_unsupported("separator_passes_command_arguments_through") {
        return;
    }
    let env = TestEnv::new("separator");
    let output = env.run(&["--", "sh", "-c", "echo separator-ok"]);
    assert_succeeded(&output, "-- separator");
    assert_contains(&output, "separator-ok");
}

#[test]
fn exit_codes_are_propagated() {
    if skip_if_unsupported("exit_codes_are_propagated") {
        return;
    }
    let env = TestEnv::new("exit-code");
    let output = env.run(&["sh", "-c", "exit 7"]);
    assert_eq!(output.status.code(), Some(7));
}

#[test]
fn inspect_prints_the_plan_and_does_not_launch() {
    if skip_if_unsupported("inspect_prints_the_plan_and_does_not_launch") {
        return;
    }
    let env = TestEnv::new("inspect");
    let marker = env.workspace.join("inspect-marker");
    let output = env.run_verbose(&["--inspect", "sh", "-c", "touch /workspace/inspect-marker"]);
    assert_succeeded(&output, "--inspect");
    let text = stdout(&output);
    assert!(text.contains("nothing is enforced yet"), "{text}");
    assert!(text.contains("Workspace:"), "{text}");
    assert!(text.contains("Landlock"), "{text}");
    assert!(text.contains("/workspace"), "{text}");
    assert!(!marker.exists(), "--inspect launched the command");
}

#[test]
fn command_under_home_is_refused_with_guidance() {
    if skip_if_unsupported("command_under_home_is_refused_with_guidance") {
        return;
    }
    let env = TestEnv::new("home-command");
    let bin_dir = env.home.join("testbin");
    std::fs::create_dir_all(&bin_dir).unwrap();
    let program = bin_dir.join("localcmd");
    std::fs::write(&program, "#!/bin/sh\necho LOCAL-RAN\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();

    let output = env
        .command()
        .arg("--quiet")
        .env(
            "PATH",
            format!(
                "{}:{}",
                bin_dir.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .args(["localcmd"])
        .output()
        .unwrap();
    assert_failed(&output, "user-local executable");
    assert_contains(&output, "not visible inside the sandbox");
    assert_contains(&output, "allow-read");
    assert_not_contains(&output, "LOCAL-RAN");
}

#[test]
fn executable_inside_the_workspace_runs() {
    if skip_if_unsupported("executable_inside_the_workspace_runs") {
        return;
    }
    let env = TestEnv::new("workspace-exec");
    let script = env.workspace.join("run.sh");
    std::fs::write(&script, "#!/bin/sh\necho SCRIPT-RAN\n").unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let output = env.run(&["./run.sh"]);
    assert_succeeded(&output, "workspace script");
    assert_contains(&output, "SCRIPT-RAN");
}

#[test]
fn unknown_command_fails_without_running_anything() {
    if skip_if_unsupported("unknown_command_fails_without_running_anything") {
        return;
    }
    let env = TestEnv::new("missing-command");
    let output = env.run(&["definitely-not-a-command-xyz"]);
    assert_failed(&output, "unknown command");
    assert_contains(&output, "not found");
}
