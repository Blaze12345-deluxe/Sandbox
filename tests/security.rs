//! Independent verification of the Landlock layer and fail-closed behaviour.

mod common;

use common::*;

#[test]
fn landlock_layer_enforces_access_by_itself() {
    if skip_if_unsupported("landlock_layer_enforces_access_by_itself") {
        return;
    }
    let env = TestEnv::new("landlock-selftest");
    let output = std::process::Command::new(sandbox_bin())
        .arg("__landlock-selftest")
        .arg(&env.shared_read)
        .arg(&env.ssh_key)
        .output()
        .expect("failed to run selftest");
    assert_succeeded(&output, "Landlock selftest");
    assert_contains(&output, "allowed_dir_readable=true denied_blocked=true");
}

#[test]
fn network_can_be_disabled_independently_of_the_filesystem() {
    if skip_if_unsupported("network_can_be_disabled_independently_of_the_filesystem") {
        return;
    }
    let env = TestEnv::new("network-off");
    let output = env.run(&[
        "--network",
        "disabled",
        "sh",
        "-c",
        "cat /proc/net/dev | tail -n +3 | grep -c ':'; cat /workspace/README.md",
    ]);
    assert_succeeded(&output, "network disabled");
    // A private network namespace contains only the (down) loopback device.
    assert!(
        stdout(&output).lines().next().map(|l| l.trim()) == Some("1"),
        "unexpected network interfaces:\n{}",
        stdout(&output)
    );
    assert_not_contains(&output, "veth");
    assert_not_contains(&output, "eth0");
    assert_contains(&output, "readme");
}

#[test]
fn network_access_does_not_grant_filesystem_access() {
    if skip_if_unsupported("network_access_does_not_grant_filesystem_access") {
        return;
    }
    let env = TestEnv::new("network-on");
    let output = env.run(&[
        "--network",
        "enabled",
        "sh",
        "-c",
        "cat /workspace/README.md; cat /home/rezahusein/.ssh/id_ed25519 2>&1; echo done",
    ]);
    assert_succeeded(&output, "network enabled");
    assert_contains(&output, "readme");
    assert_contains(&output, "done");
    assert_not_contains(&output, "SSH-PRIVATE-KEY");
}

#[test]
fn missing_bubblewrap_fails_closed() {
    if skip_if_unsupported("missing_bubblewrap_fails_closed") {
        return;
    }
    let env = TestEnv::new("bwrap-missing");
    let output = env
        .command()
        .arg("--quiet")
        .env("SANDBOX_BWRAP", "/nonexistent/bwrap")
        .args(["sh", "-c", "touch /workspace/ran-anyway"])
        .output()
        .unwrap();
    assert_failed(&output, "missing Bubblewrap");
    assert_contains(&output, "SANDBOX_BWRAP");
    assert!(!env.workspace.join("ran-anyway").exists());
}

#[test]
fn host_environment_is_allowlisted() {
    if skip_if_unsupported("host_environment_is_allowlisted") {
        return;
    }
    let env = TestEnv::new("environment");
    let output = env
        .command()
        .arg("--quiet")
        .env("SECRET_TOKEN", "super-secret-token")
        .env("SSH_AUTH_SOCK", "/tmp/definitely-not-passed")
        .args(["sh", "-c", "echo \"TERM=$TERM\"; env"])
        .output()
        .unwrap();
    assert_succeeded(&output, "environment allowlist");
    assert_not_contains(&output, "SECRET_TOKEN");
    assert_not_contains(&output, "super-secret-token");
    assert_not_contains(&output, "SSH_AUTH_SOCK");
    assert_contains(&output, "TERM=dumb");
}

#[test]
fn host_sockets_are_invisible() {
    if skip_if_unsupported("host_sockets_are_invisible") {
        return;
    }
    let env = TestEnv::new("sockets");
    let socket_path = env.home.join("host.sock");
    let _listener =
        std::os::unix::net::UnixListener::bind(&socket_path).expect("cannot create host socket");
    let output = env.run_sh(&format!(
        "test -S {} && echo SOCKET-VISIBLE || echo socket-hidden",
        socket_path.display()
    ));
    assert_contains(&output, "socket-hidden");
    assert_not_contains(&output, "SOCKET-VISIBLE");
}

#[test]
fn isolation_plan_never_mounts_the_host_root() {
    if skip_if_unsupported("isolation_plan_never_mounts_the_host_root") {
        return;
    }
    let env = TestEnv::new("no-host-root");
    let output = env.run_sh(
        "for p in /home /root /boot /srv /media /mnt /opt /var/lib; do \
           test -e $p && echo \"VISIBLE:$p\"; \
         done; echo audit-done",
    );
    assert_contains(&output, "audit-done");
    assert_not_contains(&output, "VISIBLE:/home");
    assert_not_contains(&output, "VISIBLE:/root");
    // /opt and /var/lib are not runtime paths in this design.
    assert_not_contains(&output, "VISIBLE:/var/lib");
}
