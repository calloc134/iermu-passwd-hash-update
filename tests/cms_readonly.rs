//! All sockets in these tests are loopback fixtures, never a real camera.

use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use clap::Parser;
use nas_cifs_probe::{
    cms::{CmsLimits, ReadOnlyQuery, encode_readonly_query, query_protocol_version},
};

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

fn read_query(stream: &mut TcpStream) {
    let mut query = [0_u8; 4];
    stream.read_exact(&mut query).unwrap();
    assert_eq!(query, encode_readonly_query(ReadOnlyQuery::ProtocolVersion));
}

fn version_payload() -> Vec<u8> {
    let mut payload = 0x0712_5000_u32.to_be_bytes().to_vec();
    payload.extend_from_slice(b"SECRETXY");
    payload
}

fn frame(command: [u8; 2], payload: &[u8]) -> Vec<u8> {
    let mut bytes = command.to_vec();
    bytes.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

fn version_frame(payload: &[u8]) -> Vec<u8> {
    let query = encode_readonly_query(ReadOnlyQuery::ProtocolVersion);
    frame([query[0], query[1]], payload)
}

fn no_further_requests(stream: &mut TcpStream) {
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).unwrap();
    assert!(
        bytes.is_empty(),
        "no login, retry or configuration request is permitted"
    );
}

#[test]
fn allowlisted_query_contains_only_the_empty_readonly_request() {
    let query = encode_readonly_query(ReadOnlyQuery::ProtocolVersion);
    assert_eq!(query, [0x05, 0x11, 0, 0]);
}

#[test]
fn twelve_byte_version_reply_is_parsed_without_login_or_configuration() {
    let (address, worker) = stub(|mut stream| {
        read_query(&mut stream);
        stream
            .write_all(&version_frame(&version_payload()))
            .unwrap();
        no_further_requests(&mut stream);
    });
    let summary = query_protocol_version(address, CmsLimits::default(), true).unwrap();
    worker.join().unwrap();
    assert_eq!(summary.raw_version_word, 0x0712_5000);
    assert_eq!(summary.protocol_version, 0x7125);
    assert_eq!(summary.protocol_version_hex, "0x7125");
    assert_eq!(summary.response_len, 12);
    assert_eq!(summary.unparsed_response_bytes, 8);
    assert_eq!(summary.cms_commands_sent, 1);
    assert!(!summary.authenticated);
    assert!(!summary.firmware_identity_verified);
    assert!(!summary.nas_configuration_compatible);
    assert!(!summary.mount_execution_verified);
    assert!(
        !serde_json::to_string(&summary)
            .unwrap()
            .contains("SECRETXY")
    );
}

#[test]
fn four_byte_reference_reply_remains_supported() {
    let (address, worker) = stub(|mut stream| {
        read_query(&mut stream);
        stream
            .write_all(&version_frame(&version_payload()[..4]))
            .unwrap();
    });
    let summary = query_protocol_version(address, CmsLimits::default(), true).unwrap();
    worker.join().unwrap();
    assert_eq!(summary.unparsed_response_bytes, 0);
    assert_eq!(summary.protocol_version, 0x7125);
}

#[test]
fn response_length_uses_big_endian_not_little_endian() {
    let (address, worker) = stub(|mut stream| {
        read_query(&mut stream);
        let mut payload = vec![0; 256];
        payload[..4].copy_from_slice(&version_payload()[..4]);
        let response = version_frame(&payload);
        assert_eq!(&response[2..4], &[1, 0]);
        stream.write_all(&response).unwrap();
    });
    let summary = query_protocol_version(address, CmsLimits::default(), true).unwrap();
    worker.join().unwrap();
    assert_eq!(summary.response_len, 256);
    assert_eq!(summary.unparsed_response_bytes, 252);
}

#[test]
fn fragmented_header_and_payload_are_accumulated() {
    let (address, worker) = stub(|mut stream| {
        read_query(&mut stream);
        for byte in version_frame(&version_payload()) {
            stream.write_all(&[byte]).unwrap();
            thread::sleep(Duration::from_millis(1));
        }
    });
    let summary = query_protocol_version(address, CmsLimits::default(), true).unwrap();
    worker.join().unwrap();
    assert_eq!(summary.protocol_version, 0x7125);
}

#[test]
fn bounded_unmatched_frames_are_consumed_before_the_expected_reply() {
    let (address, worker) = stub(|mut stream| {
        read_query(&mut stream);
        let mut response = frame([0xee, 1], b"abc");
        response.extend_from_slice(&frame([0xee, 2], &[]));
        response.extend_from_slice(&version_frame(&version_payload()));
        stream.write_all(&response).unwrap();
        no_further_requests(&mut stream);
    });
    let limits = CmsLimits {
        max_unmatched_frames: 2,
        ..CmsLimits::default()
    };
    let summary = query_protocol_version(address, limits, true).unwrap();
    worker.join().unwrap();
    assert_eq!(summary.skipped_response_frames, 2);
    assert_eq!(summary.cms_commands_sent, 1);
}

#[test]
fn too_many_unmatched_frames_fail_without_resending_the_query() {
    let (address, worker) = stub(|mut stream| {
        read_query(&mut stream);
        let response = frame([0xee, 1], &[]).repeat(3);
        stream.write_all(&response).unwrap();
        no_further_requests(&mut stream);
    });
    let limits = CmsLimits {
        max_unmatched_frames: 2,
        ..CmsLimits::default()
    };
    let error = query_protocol_version(address, limits, true).unwrap_err();
    worker.join().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("unmatched-response limit"));
}

#[test]
fn zero_skip_limit_rejects_the_first_unmatched_header() {
    let (address, worker) = stub(|mut stream| {
        read_query(&mut stream);
        stream.write_all(&frame([0xee, 1], &[])).unwrap();
    });
    let limits = CmsLimits {
        max_unmatched_frames: 0,
        ..CmsLimits::default()
    };
    let error = query_protocol_version(address, limits, true).unwrap_err();
    worker.join().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn advertised_payload_length_is_checked_before_body_allocation_or_reading() {
    let (address, worker) = stub(|mut stream| {
        read_query(&mut stream);
        let query = encode_readonly_query(ReadOnlyQuery::ProtocolVersion);
        stream.write_all(&[query[0], query[1], 0x10, 0x01]).unwrap();
        no_further_requests(&mut stream);
    });
    let error = query_protocol_version(address, CmsLimits::default(), true).unwrap_err();
    worker.join().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("length limit"));
}

#[test]
fn truncated_header_is_an_eof_error_and_is_not_retried() {
    let (address, worker) = stub(|mut stream| {
        read_query(&mut stream);
        stream.write_all(&[0x05, 0x11]).unwrap();
    });
    let error = query_protocol_version(address, CmsLimits::default(), true).unwrap_err();
    worker.join().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
}

#[test]
fn truncated_body_is_an_eof_error() {
    let (address, worker) = stub(|mut stream| {
        read_query(&mut stream);
        let response = version_frame(&version_payload());
        stream.write_all(&response[..8]).unwrap();
    });
    let error = query_protocol_version(address, CmsLimits::default(), true).unwrap_err();
    worker.join().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
}

#[test]
fn short_or_empty_version_payload_is_not_a_successful_version() {
    for payload in [&[][..], &[1, 2, 3][..]] {
        let payload = payload.to_vec();
        let (address, worker) = stub(move |mut stream| {
            read_query(&mut stream);
            stream.write_all(&version_frame(&payload)).unwrap();
        });
        let error = query_protocol_version(address, CmsLimits::default(), true).unwrap_err();
        worker.join().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}

#[test]
fn permission_and_invalid_limits_are_rejected_before_connecting() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let error = query_protocol_version(address, CmsLimits::default(), false).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    for limits in [
        CmsLimits {
            timeout: Duration::ZERO,
            ..CmsLimits::default()
        },
        CmsLimits {
            timeout: Duration::from_secs(31),
            ..CmsLimits::default()
        },
        CmsLimits {
            timeout: Duration::MAX,
            ..CmsLimits::default()
        },
        CmsLimits {
            max_response_len: 3,
            ..CmsLimits::default()
        },
        CmsLimits {
            max_response_len: 65536,
            ..CmsLimits::default()
        },
        CmsLimits {
            max_unmatched_frames: 17,
            ..CmsLimits::default()
        },
    ] {
        assert_eq!(
            query_protocol_version(address, limits, true)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
    }
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        io::ErrorKind::WouldBlock
    );
}

#[test]
fn invalid_target_is_rejected_before_opening_a_socket() {
    for address in ["0.0.0.0:3357", "127.0.0.1:0", "224.0.0.1:3357"] {
        let error = query_protocol_version(address.parse().unwrap(), CmsLimits::default(), true)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}

#[test]
fn slow_body_fragments_do_not_extend_the_total_deadline() {
    let (address, worker) = stub(|mut stream| {
        read_query(&mut stream);
        let query = encode_readonly_query(ReadOnlyQuery::ProtocolVersion);
        stream.write_all(&[query[0], query[1], 0, 60]).unwrap();
        for _ in 0..60 {
            if stream.write_all(&[0]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
    });
    let limits = CmsLimits {
        timeout: Duration::from_millis(100),
        ..CmsLimits::default()
    };
    let started = Instant::now();
    let error = query_protocol_version(address, limits, true).unwrap_err();
    let elapsed = started.elapsed();
    worker.join().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert!(
        elapsed < Duration::from_millis(400),
        "total deadline was extended: {elapsed:?}"
    );
}

#[test]
fn silence_after_the_query_times_out_without_a_retry() {
    let (address, worker) = stub(|mut stream| {
        read_query(&mut stream);
        // Wait for the client to close at its deadline, not for a second query.
        no_further_requests(&mut stream);
    });
    let limits = CmsLimits {
        timeout: Duration::from_millis(40),
        ..CmsLimits::default()
    };
    let error = query_protocol_version(address, limits, true).unwrap_err();
    worker.join().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}

#[test]
fn unmatched_frames_do_not_reset_the_transaction_deadline() {
    let (address, worker) = stub(|mut stream| {
        read_query(&mut stream);
        for _ in 0..16 {
            if stream.write_all(&frame([0xee, 1], &[])).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
    });
    let limits = CmsLimits {
        timeout: Duration::from_millis(90),
        max_unmatched_frames: 16,
        ..CmsLimits::default()
    };
    let error = query_protocol_version(address, limits, true).unwrap_err();
    worker.join().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
}
