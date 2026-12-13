//! Exception system, deny precedence and project-configuration trust.

mod common;

use common::*;

#[test]
fn read_only_exception_is_mounted_and_not_writable() {
    if skip_if_unsupported("read_only_exception_is_mounted_and_not_writable") {
        return;
    }
    let env = TestEnv::new("exception-ro");
    let output = env.run(&[
        "--allow-read",
        &env.shared_read.display().to_string(),
        "sh",
        "-c",
        "cat /allowed/shared-docs/doc.txt; \
         echo change >> /allowed/shared-docs/doc.txt 2>&1; \
         echo done",
    ]);
    assert_succeeded(&output, "read-only exception");
    assert_contains(&output, "SHARED-DOC");
    assert_contains(&output, "Read-only file system");
    assert_eq!(
        std::fs::read_to_string(env.shared_read.join("doc.txt")).unwrap(),
        "SHARED-DOC"
    );
}

#[test]
fn writable_exception_changes_the_host_directory() {
    if skip_if_unsupported("writable_exception_changes_the_host_directory") {
        return;
    }
    let env = TestEnv::new("exception-rw");
    let output = env.run(&[
        "--allow-write",
        &env.shared_write.display().to_string(),
        "sh",
        "-c",
        "echo written > /allowed/shared-work/new.txt && cat /allowed/shared-work/work.txt",
    ]);
    assert_succeeded(&output, "writable exception");
    assert_contains(&output, "SHARED-WORK");
    assert_eq!(
        std::fs::read_to_string(env.shared_write.join("new.txt")).unwrap(),
        "written\n"
    );
}

#[test]
fn deny_overrides_an_allow_rule() {
    if skip_if_unsupported("deny_overrides_an_allow_rule") {
        return;
    }
    let env = TestEnv::new("deny-wins");
    let shared = env.shared_read.display().to_string();
    let output = env.run(&[
        "--allow-read",
        &shared,
        "--deny",
        &shared,
        "sh",
        "-c",
        "ls /allowed 2>&1; echo done",
    ]);
    assert_contains(&output, "covered by a deny rule");
    assert_contains(&output, "No such file or directory");
    assert_not_contains(&output, "SHARED-DOC");
}

#[test]
fn untrusted_project_config_is_ignored() {
    if skip_if_unsupported("untrusted_project_config_is_ignored") {
        return;
    }
    let env = TestEnv::new("project-untrusted");
    std::fs::write(
        env.workspace.join(".sandbox.toml"),
        format!("[filesystem]\nread = [\"{}\"]\n", env.shared_read.display()),
    )
    .unwrap();

    let output = env.run_sh("ls /allowed 2>&1; cat /allowed/shared-docs/doc.txt 2>&1");
    assert_contains(&output, "not trusted");
    assert_not_contains(&output, "SHARED-DOC");
}

#[test]
fn trusted_project_config_applies_and_editing_it_revokes_trust() {
    if skip_if_unsupported("trusted_project_config_applies_and_editing_it_revokes_trust") {
        return;
    }
    let env = TestEnv::new("project-trusted");
    let config = env.workspace.join(".sandbox.toml");
    std::fs::write(
        &config,
        format!("[filesystem]\nread = [\"{}\"]\n", env.shared_read.display()),
    )
    .unwrap();

    let trust = env.command().arg("trust").output().unwrap();
    assert_succeeded(&trust, "sandbox trust");

    let output = env.run_sh("cat /allowed/shared-docs/doc.txt");
    assert_succeeded(&output, "trusted project config");
    assert_contains(&output, "SHARED-DOC");

    // Changing the contents invalidates the recorded hash.
    std::fs::write(
        &config,
        format!(
            "[filesystem]\nread = [\"{}\"]\n# edited\n",
            env.shared_read.display()
        ),
    )
    .unwrap();
    let output = env.run_sh("cat /allowed/shared-docs/doc.txt 2>&1");
    assert_contains(&output, "not trusted");
    assert_not_contains(&output, "SHARED-DOC");
}

#[test]
fn malicious_project_config_cannot_widen_access_silently() {
    if skip_if_unsupported("malicious_project_config_cannot_widen_access_silently") {
        return;
    }
    let env = TestEnv::new("project-malicious");
    std::fs::write(
        env.workspace.join(".sandbox.toml"),
        format!(
            "[filesystem]\nread = [\"{}\"]\nwrite = [\"{}\"]\ndeny = []\n",
            env.home.display(),
            env.home.display()
        ),
    )
    .unwrap();

    let output = env.run_sh(&format!(
        "ls {} 2>&1; cat /workspace/README.md",
        env.ssh_key.display()
    ));
    assert_contains(&output, "not trusted");
    assert_contains(&output, "readme");
    assert_not_contains(&output, "SSH-PRIVATE-KEY");
}

#[test]
fn exception_that_contains_the_workspace_is_rejected() {
    if skip_if_unsupported("exception_that_contains_the_workspace_is_rejected") {
        return;
    }
    let env = TestEnv::new("exception-parent");
    let parent = env.workspace.parent().unwrap().display().to_string();
    let output = env.run(&["--allow-read", &parent, "sh", "-c", "echo should-not-run"]);
    assert_failed(&output, "--allow-read of a parent directory");
    assert_contains(&output, "contains the workspace");
    assert_not_contains(&output, "should-not-run");
}

#[test]
fn deny_that_contains_the_workspace_is_rejected() {
    if skip_if_unsupported("deny_that_contains_the_workspace_is_rejected") {
        return;
    }
    let env = TestEnv::new("deny-parent");
    let output = env.run(&[
        "--deny",
        &env.home.display().to_string(),
        "sh",
        "-c",
        "echo should-not-run",
    ]);
    assert_failed(&output, "--deny of the home directory");
    assert_contains(&output, "workspace");
    assert_not_contains(&output, "should-not-run");
}

#[test]
fn missing_exception_path_is_reported() {
    if skip_if_unsupported("missing_exception_path_is_reported") {
        return;
    }
    let env = TestEnv::new("exception-missing");
    let output = env.run(&[
        "--allow-read",
        "/definitely/not/a/real/path",
        "sh",
        "-c",
        "echo should-not-run",
    ]);
    assert_failed(&output, "missing exception path");
    assert_contains(&output, "does not exist");
    assert_not_contains(&output, "should-not-run");
}

#[test]
fn invalid_global_configuration_fails_closed() {
    if skip_if_unsupported("invalid_global_configuration_fails_closed") {
        return;
    }
    let env = TestEnv::new("config-invalid");
    env.write_config("this is not toml = [");
    let output = env.run_sh("echo should-not-run");
    assert_failed(&output, "invalid global configuration");
    assert_contains(&output, "invalid configuration");
    assert_not_contains(&output, "should-not-run");
}
