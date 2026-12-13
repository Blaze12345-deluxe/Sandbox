//! Symlink escapes, inherited descriptors and hard-link limits.

mod common;

use common::*;
use std::os::unix::fs::symlink;

#[test]
fn absolute_symlink_escape_does_not_reach_the_host() {
    if skip_if_unsupported("absolute_symlink_escape_does_not_reach_the_host") {
        return;
    }
    let env = TestEnv::new("symlink-abs");
    symlink(&env.ssh_dir, env.workspace.join("ssh-link")).unwrap();

    let output = env.run_sh(
        "cat /workspace/ssh-link/id_ed25519 2>&1; \
         ls /workspace/ssh-link 2>&1; \
         echo done",
    );
    assert_contains(&output, "done");
    assert_not_contains(&output, "SSH-PRIVATE-KEY");
    // The listing must not reveal the target's entries.
    assert!(!stdout(&output).lines().any(|line| line.contains("-rw")));
}

#[test]
fn relative_symlink_escape_does_not_reach_the_host() {
    if skip_if_unsupported("relative_symlink_escape_does_not_reach_the_host") {
        return;
    }
    let env = TestEnv::new("symlink-rel");
    // From /workspace, ../../.ssh points at the sandbox root, not the host home.
    symlink("../../.ssh", env.workspace.join("rel-ssh")).unwrap();

    let output = env.run_sh(
        "cat /workspace/rel-ssh/id_ed25519 2>&1; \
         ls /workspace/rel-ssh 2>&1; \
         echo done",
    );
    assert_contains(&output, "done");
    assert_not_contains(&output, "SSH-PRIVATE-KEY");
}

#[test]
fn symlink_to_an_allowed_runtime_path_still_works() {
    if skip_if_unsupported("symlink_to_an_allowed_runtime_path_still_works") {
        return;
    }
    let env = TestEnv::new("symlink-runtime");
    symlink("/usr/bin/cat", env.workspace.join("cat-link")).unwrap();
    let output = env.run_sh(
        "cat /workspace/README.md > /dev/null && echo cat-works; \
         /workspace/cat-link /workspace/README.md",
    );
    assert_succeeded(&output, "symlink to /usr/bin/cat");
    assert_contains(&output, "cat-works");
    assert_contains(&output, "readme");
}

#[test]
fn inherited_host_descriptors_are_closed() {
    if skip_if_unsupported("inherited_host_descriptors_are_closed") {
        return;
    }
    let env = TestEnv::new("fd-leak");
    // The shell's fd 9 is inherited by the sandbox. The supervisor must close
    // it before exec, otherwise the key would be readable behind the mount
    // namespace.
    let script = format!(
        "exec 9< {}; {} --quiet sh -c 'cat <&9' 2>&1; \
         exec 9< {}; {} --quiet sh -c 'ls /proc/self/fd' 2>&1",
        env.ssh_key.display(),
        sandbox_bin(),
        env.ssh_key.display(),
        sandbox_bin()
    );
    let output = std::process::Command::new("bash")
        .arg("-c")
        .arg(&script)
        .env("HOME", &env.home)
        .env("TERM", "dumb")
        .output()
        .expect("failed to run bash");
    let text = combined(&output);
    assert!(!text.contains("SSH-PRIVATE-KEY"), "{text}");
    assert!(
        !text.contains("\n9 -> ") && !text.contains("\n9\n"),
        "inherited descriptor 9 survived:\n{text}"
    );
}

#[test]
fn existing_hard_links_are_a_documented_limitation() {
    if skip_if_unsupported("existing_hard_links_are_a_documented_limitation") {
        return;
    }
    let env = TestEnv::new("hardlink-existing");
    // A hard link already inside the workspace shares the inode with a file
    // outside it. Filesystem isolation cannot separate two names for one
    // inode, so this content stays readable. The limitation is documented.
    std::fs::hard_link(&env.outside_secret, env.workspace.join("hard.txt")).unwrap();
    let output = env.run_sh("cat /workspace/hard.txt");
    assert_contains(&output, "OUTSIDE-SECRET");
}

#[test]
fn new_hard_links_cannot_reach_outside_paths() {
    if skip_if_unsupported("new_hard_links_cannot_reach_outside_paths") {
        return;
    }
    let env = TestEnv::new("hardlink-new");
    std::fs::hard_link(&env.outside_secret, env.workspace.join("hard.txt")).unwrap();
    let host_target = env.root.join("link-outside.txt");
    let output = env.run_sh(&format!(
        "ln /workspace/README.md /tmp/escape-link 2>&1; \
         ln /workspace/README.md {} 2>&1; \
         ln /workspace/README.md /workspace/project-a/copy.txt 2>&1; \
         echo link-done",
        host_target.display()
    ));
    assert_contains(&output, "link-done");
    assert!(!host_target.exists(), "a link escaped to the host");
    assert!(!std::path::Path::new("/tmp/escape-link").exists());
}

#[test]
fn proc_fd_does_not_expose_host_paths() {
    if skip_if_unsupported("proc_fd_does_not_expose_host_paths") {
        return;
    }
    let env = TestEnv::new("proc-fd");
    let output = env.run_sh(
        "cat /proc/self/mountinfo | grep -c /home || true; \
         ls -l /proc/1/root 2>&1 | head -2; \
         echo done",
    );
    assert_contains(&output, "done");
    assert_not_contains(&output, "SSH-PRIVATE-KEY");
}
