use std::{
    io::{Read, Write},
    net::TcpListener,
    time::Duration,
};

use super::{cifs_peer::*, *};
use clap::CommandFactory;

fn synthetic_config() -> FixedConfig<'static> {
    FixedConfig {
        cms_username: "cms-user",
        cms_password: "cms-pass",
        nas_password: "nas-pass",
        nas_server_ip: "192.0.2.123",
        nas_share: "test-share/sub",
        nas_capacity_units: 0x01020304,
    }
}

fn assert_no_secrets(text: &str) {
    for secret in ["cms-user", "cms-pass", "ur_192.0.2.123_er", "nas-pass"] {
        assert!(!text.contains(secret));
    }
    // Neither of the two encoded credential-bearing payloads is displayed.
    assert!(!text.contains("payload"));
}

#[test]
fn cli_accepts_exactly_one_ipv4_and_has_consistent_help() {
    CameraCifsCli::command().debug_assert();
    for ip in ["192.168.58.1", "127.0.0.1"] {
        let cli = CameraCifsCli::try_parse_from(["camera-cifs", ip]).unwrap();
        assert_eq!(cli.camera_ip, ip.parse::<Ipv4Addr>().unwrap());
        assert_eq!(cli.nas_server_ip, Ipv4Addr::new(192, 168, 58, 2));
    }
    for args in [
        vec!["camera-cifs"],
        vec!["camera-cifs", "192.168.58.1", "extra"],
        vec!["camera-cifs", "999.1.1.1"],
        vec!["camera-cifs", "::1"],
        vec!["camera-cifs", "localhost"],
        vec!["camera-cifs", "192.168.58.1:3357"],
        vec!["camera-cifs", "192.168.58.1", "--allow-network"],
        vec!["camera-cifs", "192.168.58.1", "--password", "value"],
    ] {
        assert!(CameraCifsCli::try_parse_from(args).is_err());
    }
    let error = CameraCifsCli::try_parse_from(["camera-cifs", "--help"])
        .err()
        .unwrap();
    assert_eq!(error.kind(), clap::error::ErrorKind::DisplayHelp);
}

#[test]
fn every_unset_or_invalid_credential_is_rejected_before_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let invalid_values = [
        "",
        "   ",
        "REPLACE_CMS_USERNAME",
        "REPLACE_CMS_PASSWORD",
        "REPLACE_NAS_USERNAME",
        "REPLACE_NAS_PASSWORD",
        "prefix_REPLACE_suffix",
        "nul\0byte",
    ];
    for field in 0..3 {
        for value in invalid_values {
            let mut config = synthetic_config();
            match field {
                0 => config.cms_username = value,
                1 => config.cms_password = value,
                _ => config.nas_password = value,
            }
            let error = configure(address, &config, CmsLimits::default())
                .err()
                .unwrap();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_no_secrets(&error.to_string());
            if value.contains("REPLACE_") {
                assert!(error.to_string().contains("unset"));
            }
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }
}

#[test]
fn invalid_nas_settings_and_byte_limits_are_rejected_before_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let mut configs = Vec::new();
    for server in ["invalid", "::1", "0.0.0.0", "255.255.255.255", "224.0.0.1"] {
        configs.push(FixedConfig {
            nas_server_ip: server,
            ..synthetic_config()
        });
    }
    for share in ["", "share\0sub"] {
        configs.push(FixedConfig {
            nas_share: share,
            ..synthetic_config()
        });
    }
    for capacity in [0, 1, u32::MAX] {
        configs.push(FixedConfig {
            nas_capacity_units: capacity,
            ..synthetic_config()
        });
    }
    let cms_too_long = "c".repeat(20);
    let nas_too_long = "n".repeat(33);
    let share_too_long = "s".repeat(51);
    configs.push(FixedConfig {
        cms_username: &cms_too_long,
        ..synthetic_config()
    });
    configs.push(FixedConfig {
        cms_password: "日本語",
        ..synthetic_config()
    });
    configs.push(FixedConfig {
        nas_password: &nas_too_long,
        ..synthetic_config()
    });
    configs.push(FixedConfig {
        nas_share: &share_too_long,
        ..synthetic_config()
    });
    for config in configs {
        let error = configure(address, &config, CmsLimits::default())
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_no_secrets(&error.to_string());
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}

#[test]
fn invalid_camera_addresses_fail_before_configuration_or_connection() {
    for ip in ["0.0.0.0", "224.0.0.1", "255.255.255.255"] {
        let address = SocketAddr::new(ip.parse().unwrap(), 3357);
        let error = configure(address, &synthetic_config(), CmsLimits::default())
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}

#[test]
fn fixed_configuration_and_default_limits_match_the_requested_values() {
    assert_eq!(fixed::CMS_PORT, 3357);
    assert_eq!(CmsLimits::default().timeout, Duration::from_millis(6000));
    assert_eq!(FIXED.nas_server_ip, "192.168.58.2");
    assert_eq!(FIXED.nas_share, "test-share");
    assert_eq!(FIXED.nas_capacity_units, 2);
    assert!(FIXED.validate().is_ok());
    let valid = FixedConfig {
        cms_username: "1234567890123456789",
        cms_password: "a b!$&;",
        nas_password: "12345678901234567890123456789012",
        nas_capacity_units: 2,
        ..synthetic_config()
    };
    assert!(valid.validate().is_ok());
}

#[test]
fn successful_exchange_reports_acceptance_without_authentication_or_mount_proof() {
    for full_echo in [false, true] {
        let (address, worker) = stub(move |stream| {
            ordinary_handshake(stream);
            mount_request(stream, "ur_192.0.2.123_er");
            if full_echo {
                echo(stream, "ur_192.0.2.123_er");
            } else {
                stream.write_all(&[0x4b, 0x3e, 0, 1, 0x81]).unwrap();
            }
        });
        let summary = configure(address, &synthetic_config(), CmsLimits::default()).unwrap();
        worker.join().unwrap(); // Also verifies no extra requests or connections.
        let output = serde_json::to_string_pretty(&summary).unwrap();
        assert_no_secrets(&output);
        let json: serde_json::Value = serde_json::from_str(&output).unwrap();
        assert_eq!(json["camera"], address.to_string());
        assert_eq!(json["login_exchange_completed"], true);
        assert_eq!(json["authentication_verified"], false);
        assert_eq!(json["nas_requests_sent"], 1);
        assert_eq!(json["cms_commands_sent"], 3);
        assert_eq!(json["nas_configuration_accepted"], true);
        assert_eq!(json["nas_response_len"], if full_echo { 142 } else { 1 });
        assert_eq!(json["mount_completion_verified"], false);
        assert_eq!(json["mount_execution_verified"], false);
    }
}

#[test]
fn all_rejection_codes_fail_without_retry_or_secret_output() {
    for code in [1, 3, 9, 10, 0, 255] {
        let (address, worker) = stub(move |stream| {
            ordinary_handshake(stream);
            mount_request(stream, "ur_192.0.2.123_er");
            stream.write_all(&[0x4b, 0x3e, 0xff, code]).unwrap();
        });
        let error = configure(address, &synthetic_config(), CmsLimits::default())
            .err()
            .unwrap();
        worker.join().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains("rejected"));
        assert!(error.to_string().contains("no automatic resend"));
        assert_no_secrets(&error.to_string());
    }
}

#[test]
fn timeout_after_configuration_leaves_state_unknown_without_resending() {
    let (address, worker) = stub(|stream| {
        ordinary_handshake(stream);
        mount_request(stream, "ur_192.0.2.123_er");
        // The shared fixture waits for EOF while the client reaches its deadline.
    });
    let limits = CmsLimits {
        timeout: Duration::from_millis(150),
        ..CmsLimits::default()
    };
    let error = configure(address, &synthetic_config(), limits)
        .err()
        .unwrap();
    worker.join().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(error.to_string().contains("device state may be unknown"));
    assert!(error.to_string().contains("no automatic resend"));
    assert_no_secrets(&error.to_string());
}

#[test]
fn login_timeout_sends_no_configuration_or_retry() {
    let (address, worker) = stub(|stream| {
        let mut version = [0; 4];
        stream.read_exact(&mut version).unwrap();
        assert_eq!(version, [5, 0x11, 0, 0]);
        stream
            .write_all(&[5, 0x11, 0, 4, 7, 0x12, 0x50, 0])
            .unwrap();
        let mut login = [0; 44];
        stream.read_exact(&mut login).unwrap();
        assert_eq!(&login[..4], &[0x45, 6, 40, 0]);
    });
    let limits = CmsLimits {
        timeout: Duration::from_millis(150),
        ..CmsLimits::default()
    };
    let error = configure(address, &synthetic_config(), limits)
        .err()
        .unwrap();
    worker.join().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(
        error
            .to_string()
            .contains("no CIFS configuration request was sent")
    );
    assert_no_secrets(&error.to_string());
}

#[test]
fn malformed_login_reply_sends_no_configuration_or_retry() {
    let (address, worker) = stub(|stream| {
        handshake(stream, &[0x45, 6, 0, 1, b'x']);
    });
    let error = configure(address, &synthetic_config(), CmsLimits::default())
        .err()
        .unwrap();
    worker.join().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_no_secrets(&error.to_string());
}

#[test]
fn malformed_echo_never_exposes_the_response_or_replays_configuration() {
    let (address, worker) = stub(|stream| {
        ordinary_handshake(stream);
        mount_request(stream, "ur_192.0.2.123_er");
        let mut response = golden_payload("ur_192.0.2.123_er");
        response[34..42].copy_from_slice(b"SECRETS!");
        stream.write_all(&[0x4b, 0x3e, 0, 142]).unwrap();
        stream.write_all(&response).unwrap();
    });
    let error = configure(address, &synthetic_config(), CmsLimits::default())
        .err()
        .unwrap();
    worker.join().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(!error.to_string().contains("SECRETS!"));
    assert_no_secrets(&error.to_string());
}

#[test]
fn nas_server_option_accepts_ipv4_and_rejects_invalid_or_missing_values() {
    let cli = CameraCifsCli::try_parse_from([
        "camera-cifs",
        "192.168.58.1",
        "--nas-server-ip",
        "192.168.58.10",
    ])
    .unwrap();
    assert_eq!(cli.nas_server_ip, Ipv4Addr::new(192, 168, 58, 10));
    for value in [
        "bad-ip",
        "::1",
        "localhost",
        "192.168.58.10:445",
        "999.1.1.1",
    ] {
        assert!(
            CameraCifsCli::try_parse_from([
                "camera-cifs",
                "192.168.58.1",
                "--nas-server-ip",
                value,
            ])
            .is_err()
        );
    }
    assert!(
        CameraCifsCli::try_parse_from(["camera-cifs", "192.168.58.1", "--nas-server-ip",]).is_err()
    );
}

#[test]
fn nas_username_and_both_server_fields_follow_the_selected_ip() {
    for (ip, username) in [
        ("192.168.58.2", "ur_192.168.58.2_er"),
        ("192.168.58.10", "ur_192.168.58.10_er"),
        ("255.255.255.254", "ur_255.255.255.254_er"),
    ] {
        let settings = FixedConfig {
            nas_server_ip: ip,
            ..synthetic_config()
        };
        let (_, config) = settings.validate().unwrap();
        let payload = config.encode();
        assert_eq!(&payload[1..1 + username.len()], username.as_bytes());
        assert!(
            payload[1 + username.len()..34]
                .iter()
                .all(|&byte| byte == 0)
        );
        assert_eq!(&payload[118..118 + ip.len()], ip.as_bytes());
        assert_eq!(
            &payload[134..138],
            &ip.parse::<Ipv4Addr>().unwrap().octets()
        );
    }
}
