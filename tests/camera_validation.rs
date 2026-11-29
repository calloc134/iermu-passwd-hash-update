use nas_cifs_probe::{cms::connect_only, nas::NasIntent};
use std::{
    io::{self, Read},
    net::{Ipv4Addr, TcpListener},
    thread,
    time::Duration,
};

#[test]
fn offline_validation_never_claims_wire_compatibility_or_sends_requests() {
    let summary = NasIntent {
        camera: "192.0.2.1:3357".parse().unwrap(),
        server: "192.0.2.2".parse().unwrap(),
        shared_path: "test-share/sub_folder".into(),
        username: Some("test-user".into()),
    }
    .validate()
    .unwrap();
    assert_eq!(summary.share, "test-share");
    assert_eq!(summary.subpath.as_deref(), Some("sub_folder"));
    assert!(!summary.wire_layout_verified);
    assert_eq!(summary.network_requests_sent, 0);
    let json = serde_json::to_string(&summary).unwrap();
    assert!(!json.contains("test-user"));
}

#[test]
fn offline_validation_enforces_current_length_and_nul_policy() {
    for path in ["", "share\0sub"] {
        let intent = NasIntent {
            camera: "127.0.0.1:3357".parse().unwrap(),
            server: Ipv4Addr::LOCALHOST,
            shared_path: path.into(),
            username: None,
        };
        assert!(intent.validate().is_err());
    }
    for path in [
        "/share",
        "share/",
        "share//sub",
        "share/..",
        "share name",
        "share;",
        "共有",
    ] {
        let intent = NasIntent {
            camera: "127.0.0.1:3357".parse().unwrap(),
            server: Ipv4Addr::LOCALHOST,
            shared_path: path.into(),
            username: Some("user,name".into()),
        };
        assert!(intent.validate().is_ok());
    }
}

#[test]
fn network_permission_is_required_for_tcp_probe() {
    let error = connect_only(
        "127.0.0.1:9".parse().unwrap(),
        Duration::from_millis(10),
        false,
    )
    .err()
    .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn tcp_probe_opens_one_connection_but_sends_zero_bytes() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = listener.local_addr().unwrap();
    let worker = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).unwrap();
        received
    });
    let result = connect_only(target, Duration::from_secs(1), true).unwrap();
    assert!(result.tcp_connected);
    assert_eq!(result.cms_commands_sent, 0);
    assert!(!result.authenticated);
    assert!(!result.mount_execution_verified);
    assert!(worker.join().unwrap().is_empty());
}
