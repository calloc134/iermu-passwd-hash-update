//! Synthetic credentials and loopback peers only. These are not camera tests.

use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
    thread::{self, JoinHandle},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use nas_cifs_probe::{
    cms::{CmsLimits, login_session},
    credentials::CmsCredentials,
};

const SYNTHETIC_JSON: &[u8] = br#"{"username":"lab-user","password":"lab-pass"}"#;
static FILE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn credential_file(bytes: &[u8]) -> PathBuf {
    let id = FILE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "nas-cifs-login-test-{}-{time}-{id}",
        std::process::id()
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
    // Retain this non-secret synthetic test artifact, as requested.
    path
}

fn credentials() -> CmsCredentials {
    CmsCredentials::from_file(&credential_file(SYNTHETIC_JSON)).unwrap()
}

fn stub(handler: impl FnOnce(TcpStream) + Send + 'static) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        handler(stream);
    });
    (address, worker)
}

fn reply(stream: &mut TcpStream, command: [u8; 2], payload: &[u8]) {
    let mut frame = command.to_vec();
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    stream.write_all(&frame).unwrap();
}

fn version(stream: &mut TcpStream, protocol: u16) {
    let mut request = [0; 4];
    stream.read_exact(&mut request).unwrap();
    assert_eq!(request, [0x05, 0x11, 0, 0]);
    reply(
        stream,
        [0x05, 0x11],
        &(u32::from(protocol) << 12).to_be_bytes(),
    );
}

fn login(stream: &mut TcpStream) {
    let mut request = [0; 44];
    stream.read_exact(&mut request).unwrap();
    assert_eq!(&request[..4], &[0x45, 0x06, 40, 0]);
    assert_eq!(&request[4..12], b"lab-user");
    assert!(request[12..24].iter().all(|&byte| byte == 0));
    assert_eq!(&request[24..32], b"lab-pass");
    assert!(request[32..].iter().all(|&byte| byte == 0));
}

fn no_more_requests(stream: &mut TcpStream) {
    let mut extra = Vec::new();
    match stream.read_to_end(&mut extra) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
        Err(error) => panic!("unexpected read error: {error}"),
    }
    assert!(
        extra.is_empty(),
        "no retry, NAS request or additional login"
    );
}

#[test]
fn login_uses_one_connection_and_never_interprets_opaque_reply_as_success() {
    for word in [0_u32, 1, 0xffff_ffff] {
        let (address, worker) = stub(move |mut stream| {
            version(&mut stream, 0x7125);
            login(&mut stream);
            reply(&mut stream, [0x45, 0x06], &word.to_be_bytes());
            no_more_requests(&mut stream);
        });
        let session = login_session(address, CmsLimits::default(), &credentials(), true).unwrap();
        let summary = session.summary();
        assert!(summary.login_exchange_completed);
        assert!(!summary.authentication_verified);
        assert_eq!(summary.login_response_semantics, "unclassified");
        assert_eq!(summary.cms_commands_sent, 2);
        assert_eq!(summary.nas_requests_sent, 0);
        assert!(!summary.post_login_version_read);
        let json = serde_json::to_string(summary).unwrap();
        assert!(!json.contains("lab-user"));
        assert!(!json.contains("lab-pass"));
        drop(session);
        worker.join().unwrap();
    }
}

#[test]
fn optional_read_reuses_the_login_connection_but_does_not_verify_authentication() {
    let (address, worker) = stub(|mut stream| {
        version(&mut stream, 0x7125);
        login(&mut stream);
        reply(&mut stream, [0x45, 0x06], &[0; 4]);
        version(&mut stream, 0x7125);
        no_more_requests(&mut stream);
    });
    let summary = login_session(address, CmsLimits::default(), &credentials(), true)
        .unwrap()
        .read_after_login()
        .unwrap();
    worker.join().unwrap();
    assert!(summary.post_login_version_read);
    assert_eq!(summary.cms_commands_sent, 3);
    assert!(!summary.authentication_verified);
    assert_eq!(summary.nas_requests_sent, 0);
}

#[test]
fn old_protocol_is_refused_without_sending_credentials_or_using_a_fallback() {
    for protocol in [0, 0x6116, 0x6117] {
        let (address, worker) = stub(move |mut stream| {
            version(&mut stream, protocol);
            no_more_requests(&mut stream);
        });
        let error = login_session(address, CmsLimits::default(), &credentials(), true)
            .err()
            .unwrap();
        worker.join().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(error.to_string().contains("credentials were not sent"));
    }
}

#[test]
fn short_login_reply_is_not_a_completed_exchange() {
    for payload in [vec![], vec![1, 2, 3]] {
        let (address, worker) = stub(move |mut stream| {
            version(&mut stream, 0x7125);
            login(&mut stream);
            reply(&mut stream, [0x45, 0x06], &payload);
            no_more_requests(&mut stream);
        });
        let error = login_session(address, CmsLimits::default(), &credentials(), true)
            .err()
            .unwrap();
        worker.join().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}

#[test]
fn oversized_login_reply_is_rejected_without_reading_the_body_or_retrying() {
    let (address, worker) = stub(|mut stream| {
        version(&mut stream, 0x7125);
        login(&mut stream);
        stream.write_all(&[0x45, 0x06, 0x10, 0x01]).unwrap();
        no_more_requests(&mut stream);
    });
    let error = login_session(address, CmsLimits::default(), &credentials(), true)
        .err()
        .unwrap();
    worker.join().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn truncated_login_reply_fails_without_retrying() {
    let (address, worker) = stub(|mut stream| {
        version(&mut stream, 0x7125);
        login(&mut stream);
        stream.write_all(&[0x45, 0x06, 0, 4, 0, 0]).unwrap();
    });
    let error = login_session(address, CmsLimits::default(), &credentials(), true)
        .err()
        .unwrap();
    worker.join().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
}

#[test]
fn expected_login_reply_can_follow_bounded_unmatched_frames() {
    let (address, worker) = stub(|mut stream| {
        version(&mut stream, 0x7125);
        login(&mut stream);
        reply(&mut stream, [0xee, 1], b"not-a-login-result");
        reply(&mut stream, [0x45, 0x06], &[0; 4]);
        no_more_requests(&mut stream);
    });
    let session = login_session(address, CmsLimits::default(), &credentials(), true).unwrap();
    assert_eq!(session.summary().skipped_response_frames, 1);
    drop(session);
    worker.join().unwrap();
}

#[test]
fn login_unmatched_limit_is_enforced_without_resending() {
    let (address, worker) = stub(|mut stream| {
        version(&mut stream, 0x7125);
        login(&mut stream);
        reply(&mut stream, [0xee, 1], &[]);
        no_more_requests(&mut stream);
    });
    let limits = CmsLimits {
        max_unmatched_frames: 0,
        ..CmsLimits::default()
    };
    let error = login_session(address, limits, &credentials(), true)
        .err()
        .unwrap();
    worker.join().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn missing_permission_or_invalid_limits_never_open_a_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let credentials = credentials();
    let error = login_session(address, CmsLimits::default(), &credentials, false)
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    let limits = CmsLimits {
        timeout: Duration::MAX,
        ..CmsLimits::default()
    };
    let error = login_session(address, limits, &credentials, true)
        .err()
        .unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn login_timeout_closes_the_connection_without_retry_or_nas_request() {
    let credentials = credentials();
    let (address, worker) = stub(|mut stream| {
        version(&mut stream, 0x7125);
        login(&mut stream);
        no_more_requests(&mut stream);
    });
    let limits = CmsLimits {
        timeout: Duration::from_millis(100),
        ..CmsLimits::default()
    };
    let error = login_session(address, limits, &credentials, true)
        .err()
        .unwrap();
    worker.join().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[test]
fn post_login_read_failure_closes_consumed_session_without_retrying() {
    let (address, worker) = stub(|mut stream| {
        version(&mut stream, 0x7125);
        login(&mut stream);
        reply(&mut stream, [0x45, 0x06], &[0; 4]);
        let mut query = [0; 4];
        stream.read_exact(&mut query).unwrap();
        assert_eq!(query, [0x05, 0x11, 0, 0]);
        reply(&mut stream, [0x05, 0x11], &[1, 2, 3]);
        no_more_requests(&mut stream);
    });
    let error = login_session(address, CmsLimits::default(), &credentials(), true)
        .unwrap()
        .read_after_login()
        .unwrap_err();
    worker.join().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn credentials_file_rejects_invalid_json_directory_and_excessive_size() {
    for bytes in [&b"not JSON with secret-marker"[..], &vec![b'x'; 4097]] {
        let error = CmsCredentials::from_file(&credential_file(bytes))
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(!error.to_string().contains("secret-marker"));
    }
    let path = credential_file(SYNTHETIC_JSON);
    assert!(CmsCredentials::from_file(path.parent().unwrap()).is_err());
}

#[cfg(unix)]
#[test]
fn credentials_file_rejects_group_access_and_symlinks() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let path = credential_file(SYNTHETIC_JSON);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(CmsCredentials::from_file(&path).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let link = path.with_file_name("link.credentials.json");
    symlink(&path, &link).unwrap();
    assert!(CmsCredentials::from_file(&link).is_err());
    assert!(CmsCredentials::from_file(&path).is_ok());
}


#[test]
fn version_and_login_share_one_total_handshake_deadline() {
    let credentials = credentials();
    let (address, worker) = stub(|mut stream| {
        let mut query = [0; 4];
        stream.read_exact(&mut query).unwrap();
        assert_eq!(query, [0x05, 0x11, 0, 0]);
        thread::sleep(Duration::from_millis(180));
        reply(&mut stream, [0x05, 0x11], &0x0712_5000_u32.to_be_bytes());
        login(&mut stream);
        thread::sleep(Duration::from_millis(180));
        // A per-command deadline reset would incorrectly accept this reply.
        let _ = stream.write_all(&[0x45, 0x06, 0, 4, 0, 0, 0, 0]);
        no_more_requests(&mut stream);
    });
    let limits = CmsLimits {
        timeout: Duration::from_millis(300),
        ..CmsLimits::default()
    };
    let error = login_session(address, limits, &credentials, true)
        .err()
        .unwrap();
    worker.join().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[test]
fn fragmented_login_reply_is_accumulated_without_replaying_the_request() {
    let (address, worker) = stub(|mut stream| {
        version(&mut stream, 0x7125);
        login(&mut stream);
        for byte in [0x45, 0x06, 0, 4, 0, 0, 0, 0] {
            stream.write_all(&[byte]).unwrap();
            thread::sleep(Duration::from_millis(1));
        }
        no_more_requests(&mut stream);
    });
    let session = login_session(address, CmsLimits::default(), &credentials(), true).unwrap();
    assert!(session.summary().login_exchange_completed);
    drop(session);
    worker.join().unwrap();
}

#[test]
fn changed_protocol_in_post_login_read_is_an_error_not_authentication_proof() {
    let (address, worker) = stub(|mut stream| {
        version(&mut stream, 0x7125);
        login(&mut stream);
        reply(&mut stream, [0x45, 0x06], &[0; 4]);
        version(&mut stream, 0x7126);
        no_more_requests(&mut stream);
    });
    let error = login_session(address, CmsLimits::default(), &credentials(), true)
        .unwrap()
        .read_after_login()
        .unwrap_err();
    worker.join().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}
