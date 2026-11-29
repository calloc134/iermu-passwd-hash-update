//! Independent synthetic wire fixtures and loopback peers only.
use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    net::{SocketAddr, TcpListener},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use nas_cifs_probe::{
    cms::{CmsLimits, login_session},
    credentials::{CmsCredentials, NasCredentials},
    nas::{CifsNasConfig, CifsNasRejection, CifsNasReply},
};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn private_file(bytes: &[u8]) -> PathBuf {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "nas-cifs-mount-test-{}-{time}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("synthetic.credentials.json");
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(&path).unwrap().write_all(bytes).unwrap();
    path
}

fn cms_credentials() -> CmsCredentials {
    CmsCredentials::from_file(&private_file(
        br#"{"username":"cms-user","password":"cms-pass"}"#,
    ))
    .unwrap()
}

fn config() -> CifsNasConfig {
    CifsNasConfig::new(
        "192.0.2.123".parse().unwrap(),
        "test-share/sub".into(),
        0x01020304,
        NasCredentials::new("nas-user".into(), "nas-pass".into()).unwrap(),
    )
    .unwrap()
}

#[path = "common/cifs_peer.rs"]
mod cifs_peer;
use cifs_peer::{echo, golden_payload, handshake, mount_request, ordinary_handshake, stub};

#[test]
fn encoder_matches_independent_wire_fixture_and_decoder() {
    let payload = config().encode();
    assert_eq!(payload, golden_payload("nas-user"));
    assert_eq!(CifsNasConfig::decode(&payload).unwrap().encode(), payload);
    assert_eq!(
        CifsNasReply::decode([0x4b, 0x3e, 0, 142], &payload).unwrap(),
        CifsNasReply::Accepted
    );
}

#[test]
fn firmware_copy_boundaries_are_enforced_without_truncation() {
    let credentials = || NasCredentials::new("u".repeat(32), "p".repeat(32)).unwrap();
    let cfg = CifsNasConfig::new(
        "192.168.255.254".parse().unwrap(),
        "s".repeat(50),
        i32::MAX as u32,
        credentials(),
    )
    .unwrap();
    let bytes = cfg.encode();
    assert_eq!(bytes[33], 0);
    assert_eq!(bytes[66], 0);
    assert_eq!(bytes[117], 0);
    assert_eq!(bytes[133], 0);
    assert_eq!(&bytes[138..], &[0x7f, 0xff, 0xff, 0xff]);
    assert!(CifsNasConfig::decode(&bytes).is_ok());
    assert!(NasCredentials::new("u".repeat(33), "p".into()).is_err());
    assert!(NasCredentials::new("u".into(), "p".repeat(33)).is_err());
    assert!(
        CifsNasConfig::new(
            "192.0.2.1".parse().unwrap(),
            "s".repeat(51),
            2,
            credentials()
        )
        .is_err()
    );
    for capacity in [0, 1, 0x80000000, u32::MAX] {
        assert!(
            CifsNasConfig::new(
                "192.0.2.1".parse().unwrap(),
                "share".into(),
                capacity,
                credentials()
            )
            .is_err()
        );
    }
}

#[test]
fn nas_fields_enforce_lengths_and_nul_without_character_allowlisting() {
    // Match the current library policy, whose character allowlist is disabled.
    for value in ["", "a\0b"] {
        assert!(NasCredentials::new("user".into(), value.into()).is_err());
        assert!(
            CifsNasConfig::new(
                "192.0.2.1".parse().unwrap(),
                value.into(),
                2,
                NasCredentials::new("u".into(), "p".into()).unwrap()
            )
            .is_err()
        );
    }
    for value in ["a;b", "a,b", "a$b", "a b", "a\nb", "日本語"] {
        assert!(NasCredentials::new("user".into(), value.into()).is_ok());
        assert!(
            CifsNasConfig::new(
                "192.0.2.1".parse().unwrap(),
                value.into(),
                2,
                NasCredentials::new("u".into(), "p".into()).unwrap()
            )
            .is_ok()
        );
    }
}

#[test]
fn malformed_configs_and_response_shapes_are_not_accepted() {
    let golden = golden_payload("nas-user");
    for length in 0..142 {
        assert!(CifsNasConfig::decode(&golden[..length]).is_err());
    }
    assert!(CifsNasConfig::decode(&[0; 143]).is_err());
    for (offset, value) in [
        (0, 3),
        (0, 0x80),
        (33, 1),
        (66, 1),
        (117, 1),
        (133, 1),
        (134, 10),
        (138, 0xff),
    ] {
        let mut bytes = golden;
        bytes[offset] = value;
        assert!(CifsNasConfig::decode(&bytes).is_err());
    }
    for header in [
        [0x4b, 0x3f, 0, 142],
        [0x4b, 0x3e, 142, 0],
        [0x4b, 0x3e, 0, 4],
        [0x4b, 0x3e, 0, 0],
    ] {
        assert!(CifsNasReply::decode(header, &golden).is_err());
    }
    assert!(CifsNasReply::decode([0x4b, 0x3e, 0xff, 1], &[0]).is_err());
}

#[test]
fn status_headers_are_payload_free_and_never_mount_success() {
    for (code, reason) in [
        (1, CifsNasRejection::General),
        (3, CifsNasRejection::InvalidRequest),
        (9, CifsNasRejection::LoginRequired),
        (10, CifsNasRejection::PermissionOrPrerequisite),
        (0, CifsNasRejection::Unclassified(0)),
        (255, CifsNasRejection::Unclassified(255)),
    ] {
        assert_eq!(
            CifsNasReply::decode([0x4b, 0x3e, 0xff, code], &[]).unwrap(),
            CifsNasReply::Rejected(reason)
        );
    }
}

#[test]
fn same_session_sends_once_and_accepts_fragmented_echo_with_bounded_skips() {
    let (address, worker) = stub(|stream| {
        ordinary_handshake(stream);
        mount_request(stream, "nas-user");
        // Unexpected normal frame and unexpected payload-free status.
        stream
            .write_all(&[5, 0x11, 0, 4, 0, 0, 0, 0, 5, 0x11, 0xff, 3])
            .unwrap();
        let mut response = vec![0x4b, 0x3e, 0, 142];
        response.extend_from_slice(&golden_payload("nas-user"));
        for chunk in response.chunks(3) {
            stream.write_all(chunk).unwrap();
        }
    });
    let summary = login_session(address, CmsLimits::default(), &cms_credentials(), true)
        .unwrap()
        .request_mount(&config(), true)
        .unwrap();
    worker.join().unwrap();
    assert!(summary.nas_configuration_accepted);
    assert_eq!(summary.login.cms_commands_sent, 3);
    assert_eq!(summary.login.nas_requests_sent, 1);
    assert_eq!(summary.login.skipped_response_frames, 2);
    assert!(!summary.login.authentication_verified);
    assert!(!summary.login.mount_execution_verified);
    assert!(!summary.mount_completion_verified);
    let json = serde_json::to_string(&summary).unwrap();
    for secret in ["cms-user", "cms-pass", "nas-user", "nas-pass"] {
        assert!(!json.contains(secret));
    }
}

#[test]
fn every_rejection_closes_without_retry_or_reconnect() {
    for code in [0, 1, 3, 9, 10, 255] {
        let (address, worker) = stub(move |stream| {
            ordinary_handshake(stream);
            mount_request(stream, "nas-user");
            stream.write_all(&[0x4b, 0x3e, 0xff, code]).unwrap();
        });
        let error = login_session(address, CmsLimits::default(), &cms_credentials(), true)
            .unwrap()
            .request_mount(&config(), true)
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        worker.join().unwrap();
    }
}

#[test]
fn malformed_echo_oversized_reply_and_unmatched_limit_close_without_retry() {
    for scenario in 0..5 {
        let (address, worker) = stub(move |stream| {
            ordinary_handshake(stream);
            mount_request(stream, "nas-user");
            match scenario {
                0 => stream.write_all(&[0x4b, 0x3e, 0, 4]).unwrap(),
                1 => stream.write_all(&[0x4b, 0x3e, 0x10, 1]).unwrap(),
                2 => stream.write_all(&[5, 0x11, 0, 0]).unwrap(),
                _ => {
                    let mut bytes = golden_payload("nas-user");
                    bytes[if scenario == 3 { 67 } else { 33 }] = b'x';
                    stream.write_all(&[0x4b, 0x3e, 0, 142]).unwrap();
                    stream.write_all(&bytes).unwrap();
                }
            }
        });
        let limits = CmsLimits {
            max_unmatched_frames: 0,
            ..CmsLimits::default()
        };
        let error = login_session(address, limits, &cms_credentials(), true)
            .unwrap()
            .request_mount(&config(), true)
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert!(!error.to_string().contains("nas-pass"));
        if scenario == 0 {
            let diagnostic = error.to_string();
            assert!(diagnostic.contains("header=4b 3e 00 04"));
            assert!(diagnostic.contains("payload_length_be=4"));
            assert!(diagnostic.contains("expected_echo_length=142"));
        }
        worker.join().unwrap();
    }
}

#[test]
fn one_byte_prefix_echo_accepts_only_request_flags_without_retry_or_secret_output() {
    for prefix in [0x81, b'p'] {
        let (address, worker) = stub(move |stream| {
            ordinary_handshake(stream);
            mount_request(stream, "nas-user");
            stream.write_all(&[0x4b, 0x3e, 0, 1]).unwrap();
            stream.write_all(&[prefix]).unwrap();
        });
        let result = login_session(address, CmsLimits::default(), &cms_credentials(), true)
            .unwrap()
            .request_mount(&config(), true);
        let output = if prefix == 0x81 {
            let summary = result.unwrap();
            assert!(summary.nas_configuration_accepted);
            assert_eq!(summary.nas_response_len, 1);
            assert_eq!(
                summary.nas_response_semantics,
                "prefix_echo_acceptance_async_worker"
            );
            assert_eq!(summary.login.nas_requests_sent, 1);
            assert!(!summary.login.authentication_verified);
            assert!(!summary.login.mount_execution_verified);
            assert!(!summary.mount_completion_verified);
            serde_json::to_string(&summary).unwrap()
        } else {
            let error = result.err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            error.to_string()
        };
        for secret in ["cms-user", "cms-pass", "nas-user", "nas-pass"] {
            assert!(!output.contains(secret));
        }
        worker.join().unwrap();
    }
}

#[test]
fn truncated_prefix_echo_is_not_accepted_or_retried() {
    let (address, worker) = stub(|stream| {
        ordinary_handshake(stream);
        mount_request(stream, "nas-user");
        stream.write_all(&[0x4b, 0x3e, 0, 1]).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
    });
    let error = login_session(address, CmsLimits::default(), &cms_credentials(), true)
        .unwrap()
        .request_mount(&config(), true)
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    worker.join().unwrap();
}

#[test]
fn truncated_or_rejected_login_never_sends_nas_configuration() {
    for reply in [vec![0x45, 6, 0, 3, 0, 0, 0], vec![0x45, 6, 0xff, 9]] {
        let (address, worker) = stub(move |stream| handshake(stream, &reply));
        assert!(login_session(address, CmsLimits::default(), &cms_credentials(), true).is_err());
        worker.join().unwrap();
    }
}

#[test]
fn absent_configuration_permission_and_small_response_limit_send_no_nas() {
    for permission in [false, true] {
        let (address, worker) = stub(ordinary_handshake);
        let limits = CmsLimits {
            max_response_len: if permission { 141 } else { 4096 },
            ..CmsLimits::default()
        };
        let error = login_session(address, limits, &cms_credentials(), true)
            .unwrap()
            .request_mount(&config(), permission)
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        worker.join().unwrap();
    }
}

#[test]
fn nas_deadline_does_not_restart_during_partial_response() {
    let (address, worker) = stub(|stream| {
        ordinary_handshake(stream);
        mount_request(stream, "nas-user");
        stream.write_all(&[0x4b, 0x3e, 0, 142, 0x81]).unwrap();
        thread::sleep(Duration::from_millis(450));
    });
    let limits = CmsLimits {
        timeout: Duration::from_millis(250),
        ..CmsLimits::default()
    };
    let error = login_session(address, limits, &cms_credentials(), true)
        .unwrap()
        .request_mount(&config(), true)
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    worker.join().unwrap();
}

#[test]
fn disconnected_mount_response_is_unknown_and_not_retried() {
    let (address, worker) = stub(|stream| {
        ordinary_handshake(stream);
        mount_request(stream, "nas-user");
        stream.write_all(&[0x4b, 0x3e, 0, 142, 0x81]).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
    });
    let error = login_session(address, CmsLimits::default(), &cms_credentials(), true)
        .unwrap()
        .request_mount(&config(), true)
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    worker.join().unwrap();
}
