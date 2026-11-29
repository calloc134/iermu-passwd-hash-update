//! Shared synthetic fixture copied from the original cifs_mount tests.
//! No real credentials or captured camera payloads; sockets are loopback only.
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    thread::{self, JoinHandle},
    time::Duration,
};

// Constructed from the ARM field copies, without invoking the encoder.
pub(crate) fn golden_payload(username: &str) -> [u8; 142] {
    let mut bytes = [0; 142];
    bytes[0] = 0x81;
    assert!(username.len() <= 32);
    bytes[1..1 + username.len()].copy_from_slice(username.as_bytes());
    bytes[34..42].copy_from_slice(b"nas-pass");
    bytes[67..81].copy_from_slice(b"test-share/sub");
    bytes[118..129].copy_from_slice(b"192.0.2.123");
    bytes[134..142].copy_from_slice(&[192, 0, 2, 123, 1, 2, 3, 4]);
    bytes
}

pub(crate) fn stub(
    handler: impl FnOnce(&mut TcpStream) + Send + 'static,
) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        handler(&mut stream);
        let mut extra = Vec::new();
        match stream.read_to_end(&mut extra) {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
            Err(error) => panic!("unexpected trailing read error: {error}"),
        }
        assert!(extra.is_empty(), "no retries or extra requests");
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    });
    (address, worker)
}

pub(crate) fn handshake(stream: &mut TcpStream, login_reply: &[u8]) {
    let mut version = [0; 4];
    stream.read_exact(&mut version).unwrap();
    assert_eq!(version, [5, 0x11, 0, 0]);
    stream
        .write_all(&[5, 0x11, 0, 4, 7, 0x12, 0x50, 0])
        .unwrap();
    let mut login = [0; 44];
    stream.read_exact(&mut login).unwrap();
    assert_eq!(&login[..4], &[0x45, 6, 40, 0]);
    assert_eq!(&login[4..12], b"cms-user");
    assert_eq!(&login[24..32], b"cms-pass");
    stream.write_all(login_reply).unwrap();
}

pub(crate) fn ordinary_handshake(stream: &mut TcpStream) {
    // Opaque login word; never reinterpreted as an authentication verdict.
    handshake(stream, &[0x45, 6, 0, 4, 0, 0, 0, 1]);
}

pub(crate) fn mount_request(stream: &mut TcpStream, username: &str) {
    let mut bytes = [0; 146];
    stream.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes[..4], &[0x4b, 0x3e, 0x8e, 0]);
    assert_eq!(&bytes[4..], &golden_payload(username));
}

pub(crate) fn echo(stream: &mut TcpStream, username: &str) {
    stream.write_all(&[0x4b, 0x3e, 0, 0x8e]).unwrap();
    stream.write_all(&golden_payload(username)).unwrap();
}
