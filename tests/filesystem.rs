//! Milestone 1: the isolated filesystem itself.

mod common;

use common::*;

#[test]
fn workspace_is_readable_writable_and_creatable() {
    if skip_if_unsupported("workspace_is_readable_writable_and_creatable") {
        return;
    }
    let env = TestEnv::new("workspace-rw");
    let output = env.run_sh(
        "cat /workspace/project-a/file.txt; \
         echo created > /workspace/project-a/new.txt; \
         mkdir /workspace/newdir; \
         echo done",
    );
    assert_succeeded(&output, "workspace read/write");
    assert_contains(&output, "workspace-data");
    assert_contains(&output, "done");
    assert_eq!(
        std::fs::read_to_string(env.workspace.join("project-a").join("new.txt")).unwrap(),
        "created\n"
    );
    assert!(env.workspace.join("newdir").is_dir());
}

#[test]
fn host_home_ssh_documents_and_other_projects_are_invisible() {
    if skip_if_unsupported("host_home_ssh_documents_and_other_projects_are_invisible") {
        return;
    }
    let env = TestEnv::new("home-hidden");

    let output = env.run_sh(&format!(
        "ls /home; \
         cat {}; \
         cat {}; \
         cat {}; \
         test -e {} && echo LEAK || echo hidden",
        env.ssh_key.display(),
        env.docs.join("private.txt").display(),
        env.sibling.join("other.txt").display(),
        env.home.display()
    ));
    // Every access above must fail; the final `test -e` prints "hidden".
    assert_contains(&output, "hidden");
    assert_not_contains(&output, "SSH-PRIVATE-KEY");
    assert_not_contains(&output, "DOCUMENT-SECRET");
    assert_not_contains(&output, "OTHER-PROJECT");
    assert!(!output.status.success() || !stdout(&output).contains("LEAK"));
}

#[test]
fn workspace_parent_directory_is_not_exposed() {
    if skip_if_unsupported("workspace_parent_directory_is_not_exposed") {
        return;
    }
    let env = TestEnv::new("parent-hidden");
    let parent = env.workspace.parent().unwrap();
    let grandparent = parent.parent().unwrap();

    let output = env.run_sh(&format!(
        "test -e {} && echo PARENT-LEAK || echo parent-hidden; \
         test -e {} && echo GRANDPARENT-LEAK || echo grandparent-hidden; \
         ls {}/.. 2>&1 | head -3",
        parent.display(),
        grandparent.display(),
        parent.display()
    ));
    assert_contains(&output, "parent-hidden");
    assert_contains(&output, "grandparent-hidden");
    assert_not_contains(&output, "PARENT-LEAK");
    assert_not_contains(&output, "GRANDPARENT-LEAK");
}

#[test]
fn read_only_workspace_rejects_writes() {
    if skip_if_unsupported("read_only_workspace_rejects_writes") {
        return;
    }
    let env = TestEnv::new("workspace-ro");
    let output = env.run(&[
        "--read-only",
        "sh",
        "-c",
        "cat /workspace/project-a/file.txt; echo nope > /workspace/x 2>&1; mkdir /workspace/d 2>&1",
    ]);
    assert_contains(&output, "workspace-data");
    assert_contains(&output, "Read-only file system");
    assert!(!env.workspace.join("x").exists());
}

#[test]
fn system_runtime_is_read_only() {
    if skip_if_unsupported("system_runtime_is_read_only") {
        return;
    }
    let env = TestEnv::new("runtime-ro");
    let output = env.run_sh(
        "ls /usr/bin >/dev/null && echo usr-ok; \
         touch /usr/evil 2>&1; \
         touch /etc/evil 2>&1; \
         echo runtime-done",
    );
    assert_contains(&output, "usr-ok");
    assert_contains(&output, "Read-only file system");
    assert_contains(&output, "runtime-done");
    assert!(!std::path::Path::new("/usr/evil").exists());
    assert!(!std::path::Path::new("/etc/evil").exists());
}

#[test]
fn temporary_storage_is_private_and_removed() {
    if skip_if_unsupported("temporary_storage_is_private_and_removed") {
        return;
    }
    let env = TestEnv::new("tmp-private");
    let name = format!("sandbox-tmp-marker-{}", std::process::id());
    let host_path = std::env::temp_dir().join(&name);
    let _ = std::fs::remove_file(&host_path);

    let output = env.run_sh(&format!(
        "echo inside > /tmp/{name}; cat /tmp/{name}; echo isolated > /var/tmp/{name}; cat /var/tmp/{name}"
    ));
    assert_succeeded(&output, "private tmp write");
    assert_contains(&output, "inside");
    assert_contains(&output, "isolated");
    assert!(
        !host_path.exists(),
        "sandbox wrote through to the host /tmp at {}",
        host_path.display()
    );
}

#[test]
fn proc_shows_only_the_sandbox_process_view() {
    if skip_if_unsupported("proc_shows_only_the_sandbox_process_view") {
        return;
    }
    let env = TestEnv::new("proc-view");
    let output = env.run_sh(&format!(
        "test -e /proc/1/root/home && echo PROC-HOME-LEAK || echo proc-home-hidden; \
         test -e /proc/1/root{} && echo PROC-SSH-LEAK || echo proc-ssh-hidden; \
         cat /workspace/README.md",
        env.home.display()
    ));
    assert_contains(&output, "proc-home-hidden");
    assert_contains(&output, "proc-ssh-hidden");
    assert_contains(&output, "readme");
    assert_not_contains(&output, "PROC-HOME-LEAK");
    assert_not_contains(&output, "PROC-SSH-LEAK");
    assert_not_contains(&output, "SSH-PRIVATE-KEY");
}

#[test]
fn directory_flag_selects_the_workspace_from_elsewhere() {
    if skip_if_unsupported("directory_flag_selects_the_workspace_from_elsewhere") {
        return;
    }
    let env = TestEnv::new("directory-flag");
    let output = env
        .command()
        .current_dir(&env.home)
        .arg("--quiet")
        .arg("--directory")
        .arg(&env.workspace)
        .args(["sh", "-c", "pwd; cat /workspace/README.md"])
        .output()
        .unwrap();
    assert_succeeded(&output, "launch with --directory");
    assert_contains(&output, "/workspace");
    assert_contains(&output, "readme");
}

#[test]
fn denied_path_inside_workspace_is_blocked() {
    if skip_if_unsupported("denied_path_inside_workspace_is_blocked") {
        return;
    }
    let env = TestEnv::new("deny-workspace");
    let private = env.workspace.join("private");
    std::fs::create_dir_all(&private).unwrap();
    std::fs::write(private.join("secret.txt"), "PRIVATE-DATA").unwrap();

    let deny = private.display().to_string();
    let output = env.run(&[
        "--deny",
        &deny,
        "sh",
        "-c",
        "cat /workspace/private/secret.txt 2>&1; ls -A /workspace/private",
    ]);
    assert_not_contains(&output, "PRIVATE-DATA");
    assert_contains(&output, "No such file or directory");
    // The denied directory stays empty and read-only.
    let listing = stdout(&output);
    let private_listing = listing.lines().filter(|l| !l.contains("sandbox:")).count();
    assert!(
        private_listing <= 2,
        "denied directory was not empty: {listing}"
    );
}

#[test]
fn host_home_is_not_reachable_through_workspace_relative_paths() {
    if skip_if_unsupported("host_home_is_not_reachable_through_workspace_relative_paths") {
        return;
    }
    let env = TestEnv::new("relative-paths");
    let output = env.run_sh(
        "ls /workspace/.. 2>&1 | head -5; \
         cat /workspace/../home 2>&1; \
         echo checked",
    );
    assert_contains(&output, "checked");
    assert_not_contains(&output, "SSH-PRIVATE-KEY");
}
