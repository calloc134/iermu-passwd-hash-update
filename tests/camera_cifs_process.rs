//! Process checks never supply real credentials or contact a real camera.
use std::process::Command;

#[test]
fn help_succeeds_before_configuration_validation() {
    let output = Command::new(env!("CARGO_BIN_EXE_camera-cifs"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(help.contains("camera-cifs [OPTIONS] <CAMERA_IP>"));
    assert!(help.contains("--nas-server-ip <IPV4>"));
    assert!(help.contains("192.168.58.2"));
    assert!(help.contains("3357"));
    for forbidden in [
        "--password",
        "--username",
        "--server",
        "--share",
        "--allow-network",
        "--allow-configuration",
    ] {
        assert!(!help.contains(forbidden));
    }
}

#[test]
fn malformed_arguments_exit_nonzero_without_success_output() {
    for args in [
        vec![],
        vec!["bad-ip"],
        vec!["::1"],
        vec!["127.0.0.1", "extra"],
        vec!["127.0.0.1", "--allow-network"],
        vec!["127.0.0.1", "--nas-server-ip", "bad-ip"],
        vec!["127.0.0.1", "--nas-server-ip", "::1"],
        vec!["127.0.0.1", "--nas-server-ip"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_camera-cifs"))
            .args(args)
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(!output.stderr.is_empty());
    }
}

#[test]
fn invalid_unicast_targets_fail_before_login_without_success_output() {
    for address in ["0.0.0.0", "224.0.0.1", "255.255.255.255"] {
        let output = Command::new(env!("CARGO_BIN_EXE_camera-cifs"))
            .arg(address)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("a single unicast IP address is required"));
        assert!(!error.contains("login exchange failed"));
        assert!(!error.contains("payload"));
    }
}

#[test]
fn invalid_nas_server_addresses_fail_before_login() {
    for address in ["0.0.0.0", "224.0.0.1", "255.255.255.255"] {
        let output = Command::new(env!("CARGO_BIN_EXE_camera-cifs"))
            .args(["127.0.0.1", "--nas-server-ip", address])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("a single unicast IP address is required"));
        assert!(!error.contains("login exchange failed"));
    }
}
