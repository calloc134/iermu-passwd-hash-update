//! Explicitly enabled, bounded version queries and ordinary CMS login exchanges.
//! Only typed fixed-purpose operations are exposed; never arbitrary commands.

use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};

use serde::Serialize;

use crate::nas::{CIFS_NAS_COMMAND, CIFS_NAS_PAYLOAD_LEN, CifsNasConfig, CifsNasReply};
use crate::{credentials::CmsCredentials, invalid_input, validate_unicast};

const LOGIN_COMMAND: [u8; 2] = [0x45, 0x06];
const AP_LOGIN_PROTOCOL_MIN: u16 = 0x6117;

#[derive(Serialize)]
pub struct ConnectionSummary {
    pub camera: SocketAddr,
    pub local: SocketAddr,
    pub tcp_connected: bool,
    pub cms_commands_sent: u8,
    pub authenticated: bool,
    pub mount_execution_verified: bool,
}

/// A closed set: callers cannot select raw IDs or attach arbitrary payloads.
#[derive(Debug, Clone, Copy)]
pub enum ReadOnlyQuery {
    ProtocolVersion,
}

impl ReadOnlyQuery {
    fn command(self) -> [u8; 2] {
        match self {
            Self::ProtocolVersion => [0x05, 0x11],
        }
    }
}

/// The sole supported query has no request payload.
pub fn encode_readonly_query(query: ReadOnlyQuery) -> [u8; 4] {
    let command = query.command();
    [command[0], command[1], 0, 0]
}

#[derive(Debug, Clone, Copy)]
pub struct CmsLimits {
    /// Total budget, including connection, write, all frames and parsing.
    pub timeout: Duration,
    pub max_response_len: usize,
    pub max_unmatched_frames: usize,
}

impl Default for CmsLimits {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(6),
            max_response_len: 4096,
            max_unmatched_frames: 4,
        }
    }
}

impl CmsLimits {
    pub fn validate(self) -> io::Result<()> {
        if self.timeout.is_zero()
            || self.timeout > Duration::from_secs(30)
            || !(4..=usize::from(u16::MAX)).contains(&self.max_response_len)
            || self.max_unmatched_frames > 16
        {
            return Err(invalid_input("invalid CMS transaction limits"));
        }
        Ok(())
    }
}

#[derive(Debug, Serialize)]
pub struct ProtocolVersionSummary {
    pub camera: SocketAddr,
    pub raw_version_word: u32,
    /// Reference CLI interpretation, not a verified firmware fingerprint.
    pub protocol_version: u16,
    pub protocol_version_hex: String,
    pub response_len: usize,
    pub unparsed_response_bytes: usize,
    pub skipped_response_frames: usize,
    pub cms_commands_sent: u8,
    pub authenticated: bool,
    pub firmware_identity_verified: bool,
    pub nas_configuration_compatible: bool,
    pub mount_execution_verified: bool,
}

/// Opens one connection, issues one read-only query, and closes it on any result.
pub fn query_protocol_version(
    camera: SocketAddr,
    limits: CmsLimits,
    allow_network: bool,
) -> io::Result<ProtocolVersionSummary> {
    let deadline = cms_deadline(camera, limits, allow_network)?;
    let mut stream = connect_cms(camera, deadline)?;
    version_exchange(&mut stream, camera, limits, deadline)
}

fn cms_deadline(camera: SocketAddr, limits: CmsLimits, allow_network: bool) -> io::Result<Instant> {
    if !allow_network {
        return Err(invalid_input(
            "CMS operation requires explicit --allow-network",
        ));
    }
    validate_unicast(camera.ip())?;
    if camera.port() == 0 {
        return Err(invalid_input("camera port must be nonzero"));
    }
    limits.validate()?;
    Ok(Instant::now() + limits.timeout)
}

fn connect_cms(camera: SocketAddr, deadline: Instant) -> io::Result<TcpStream> {
    let stream = TcpStream::connect_timeout(&camera, remaining(deadline)?)?;
    stream.set_nodelay(true)?;
    Ok(stream)
}

fn version_exchange(
    stream: &mut TcpStream,
    camera: SocketAddr,
    limits: CmsLimits,
    deadline: Instant,
) -> io::Result<ProtocolVersionSummary> {
    let (payload, skipped) = exchange_frame(
        stream,
        ReadOnlyQuery::ProtocolVersion.command(),
        &[],
        limits,
        deadline,
    )?;
    if payload.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "CMS protocol-version response requires at least four bytes",
        ));
    }
    let raw = u32::from_be_bytes(payload[..4].try_into().expect("length checked"));
    let version = ((raw >> 12) & 0xffff) as u16;
    let summary = ProtocolVersionSummary {
        camera,
        raw_version_word: raw,
        protocol_version: version,
        protocol_version_hex: format!("0x{version:04x}"),
        response_len: payload.len(),
        unparsed_response_bytes: payload.len() - 4,
        skipped_response_frames: skipped,
        cms_commands_sent: 1,
        authenticated: false,
        firmware_identity_verified: false,
        nas_configuration_compatible: false,
        mount_execution_verified: false,
    };
    remaining(deadline)?;
    Ok(summary)
}

// Private transport: there is no public arbitrary command/payload interface.
fn exchange_frame(
    stream: &mut TcpStream,
    command: [u8; 2],
    request: &[u8],
    limits: CmsLimits,
    deadline: Instant,
) -> io::Result<(Vec<u8>, usize)> {
    let length = u16::try_from(request.len())
        .map_err(|_| invalid_input("CMS request is too large"))?
        .to_le_bytes();
    write_exact_deadline(
        stream,
        &[command[0], command[1], length[0], length[1]],
        deadline,
    )?;
    write_exact_deadline(stream, request, deadline)?;
    let mut skipped = 0;
    loop {
        let mut header = [0_u8; 4];
        read_exact_deadline(stream, &mut header, deadline)?;
        // Normal response length is BE in the reference implementation.
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        if length > limits.max_response_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "CMS response exceeds the configured length limit",
            ));
        }
        let matched = header[..2] == command;
        if !matched && skipped >= limits.max_unmatched_frames {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "CMS unmatched-response limit exceeded",
            ));
        }
        let mut payload = vec![0_u8; length];
        read_exact_deadline(stream, &mut payload, deadline)?;
        if !matched {
            skipped += 1;
            continue;
        }
        remaining(deadline)?;
        return Ok((payload, skipped));
    }
}

#[derive(Debug, Serialize)]
pub struct LoginSummary {
    pub camera: SocketAddr,
    pub protocol_version: u16,
    pub protocol_version_hex: String,
    pub login_exchange_completed: bool,
    pub login_response_len: usize,
    pub login_response_semantics: &'static str,
    pub authentication_verified: bool,
    pub post_login_version_read: bool,
    pub cms_commands_sent: u8,
    pub skipped_response_frames: usize,
    pub nas_requests_sent: u8,
    pub mount_execution_verified: bool,
}

/// A connection after the ordinary login exchange, not proof of authentication.
/// Supports one consuming version query or one explicitly permitted CIFS request.
pub struct LoginSession {
    stream: TcpStream,
    limits: CmsLimits,
    summary: LoginSummary,
}

impl LoginSession {
    pub fn summary(&self) -> &LoginSummary {
        &self.summary
    }

    /// Consumes the session even on error. A lost reply leaves device state
    /// unknown; callers must not automatically replay this configuration write.
    pub fn request_mount(
        mut self,
        config: &CifsNasConfig,
        allow_configuration: bool,
    ) -> io::Result<NasMountSummary> {
        if !allow_configuration {
            return Err(invalid_input(
                "NAS configuration requires explicit --allow-configuration",
            ));
        }
        if self.limits.max_response_len < CIFS_NAS_PAYLOAD_LEN {
            return Err(invalid_input(
                "NAS response limit must allow the 142-byte echo",
            ));
        }
        let deadline = Instant::now() + self.limits.timeout;
        let request = config.encode();
        write_exact_deadline(&mut self.stream, &[0x4b, 0x3e, 142, 0], deadline)?;
        write_exact_deadline(&mut self.stream, &request, deadline)?;
        let mut skipped = 0;
        loop {
            let mut header = [0; 4];
            read_exact_deadline(&mut self.stream, &mut header, deadline)?;
            let matched = header[..2] == CIFS_NAS_COMMAND;
            // Firmware status frames ffXX contain no payload at all.
            let length = if header[2] == 0xff {
                0
            } else {
                usize::from(u16::from_be_bytes([header[2], header[3]]))
            };
            if length > self.limits.max_response_len {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "CMS response exceeds the configured length limit",
                ));
            }
            if !matched && skipped >= self.limits.max_unmatched_frames {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "CMS unmatched-response limit exceeded",
                ));
            }
            if matched && header[2] != 0xff && ![1, CIFS_NAS_PAYLOAD_LEN].contains(&length) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "invalid CIFS NAS response length: header={:02x} {:02x} {:02x} {:02x}, payload_length_be={length}, expected_prefix_length=1, expected_echo_length={CIFS_NAS_PAYLOAD_LEN}",
                        header[0], header[1], header[2], header[3]
                    ),
                ));
            }
            let mut payload = vec![0; length];
            read_exact_deadline(&mut self.stream, &mut payload, deadline)?;
            if !matched {
                skipped += 1;
                continue;
            }
            match CifsNasReply::decode(header, &payload)? {
                CifsNasReply::Rejected(reason) => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "CMS rejected CIFS NAS configuration: {reason:?}; request was not retried"
                        ),
                    ));
                }
                CifsNasReply::Accepted if payload != request[..length] => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "CIFS NAS response echo differs from request; device state is unknown",
                    ));
                }
                CifsNasReply::Accepted => {}
            }
            remaining(deadline)?;
            self.summary.cms_commands_sent += 1;
            self.summary.nas_requests_sent = 1;
            self.summary.skipped_response_frames += skipped;
            return Ok(NasMountSummary {
                login: self.summary,
                nas_configuration_accepted: true,
                nas_response_semantics: if length == 1 {
                    "prefix_echo_acceptance_async_worker"
                } else {
                    "echo_acceptance_async_worker"
                },
                nas_response_len: length,
                mount_completion_verified: false,
            });
        }
    }

    /// Consumes and closes the session on success or failure; no replay/retry.
    pub fn read_after_login(mut self) -> io::Result<LoginSummary> {
        let deadline = Instant::now() + self.limits.timeout;
        let version =
            version_exchange(&mut self.stream, self.summary.camera, self.limits, deadline)?;
        if version.protocol_version != self.summary.protocol_version {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "CMS protocol version changed within the session",
            ));
        }
        self.summary.cms_commands_sent += 1;
        self.summary.skipped_response_frames += version.skipped_response_frames;
        self.summary.post_login_version_read = true;
        Ok(self.summary)
    }
}

#[derive(Serialize)]
pub struct NasMountSummary {
    #[serde(flatten)]
    pub login: LoginSummary,
    pub nas_configuration_accepted: bool,
    pub nas_response_semantics: &'static str,
    pub nas_response_len: usize,
    pub mount_completion_verified: bool,
}

/// Version and login share one connection and one total handshake deadline.
/// An opaque reply is recorded as an exchange, never interpreted as success.
pub fn login_session(
    camera: SocketAddr,
    limits: CmsLimits,
    credentials: &CmsCredentials,
    allow_network: bool,
) -> io::Result<LoginSession> {
    let deadline = cms_deadline(camera, limits, allow_network)?;
    let mut stream = connect_cms(camera, deadline)?;
    let version = version_exchange(&mut stream, camera, limits, deadline)?;
    if version.protocol_version <= AP_LOGIN_PROTOCOL_MIN {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "CMS protocol does not support the reference AP-login branch; credentials were not sent",
        ));
    }
    let (reply, skipped) = exchange_frame(
        &mut stream,
        LOGIN_COMMAND,
        credentials.payload(),
        limits,
        deadline,
    )?;
    if reply.len() < 4 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "CMS login response requires at least four bytes",
        ));
    }
    remaining(deadline)?;
    Ok(LoginSession {
        stream,
        limits,
        summary: LoginSummary {
            camera,
            protocol_version: version.protocol_version,
            protocol_version_hex: version.protocol_version_hex,
            login_exchange_completed: true,
            login_response_len: reply.len(),
            login_response_semantics: "unclassified",
            authentication_verified: false,
            post_login_version_read: false,
            cms_commands_sent: 2,
            skipped_response_frames: version.skipped_response_frames + skipped,
            nas_requests_sent: 0,
            mount_execution_verified: false,
        },
    })
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "CMS transaction deadline expired",
        ));
    }
    Ok(remaining)
}

// Recompute the remaining budget before every syscall, not only every frame.
fn read_exact_deadline(
    stream: &mut TcpStream,
    bytes: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    let mut offset = 0;
    while offset < bytes.len() {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        match stream.read(&mut bytes[offset..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "CMS response closed before completion",
                ));
            }
            Ok(count) => offset += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "CMS transaction read timed out",
                ));
            }
            Err(error) => return Err(error),
        }
    }
    remaining(deadline)?;
    Ok(())
}

fn write_exact_deadline(stream: &mut TcpStream, bytes: &[u8], deadline: Instant) -> io::Result<()> {
    let mut offset = 0;
    while offset < bytes.len() {
        stream.set_write_timeout(Some(remaining(deadline)?))?;
        match stream.write(&bytes[offset..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "CMS query write stopped",
                ));
            }
            Ok(count) => offset += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "CMS transaction write timed out",
                ));
            }
            Err(error) => return Err(error),
        }
    }
    remaining(deadline)?;
    Ok(())
}

pub fn connect_only(
    camera: SocketAddr,
    timeout: Duration,
    allow_network: bool,
) -> io::Result<ConnectionSummary> {
    // Check permission before opening any socket, including loopback.
    if !allow_network {
        return Err(invalid_input("TCP probe requires explicit --allow-network"));
    }
    validate_unicast(camera.ip())?;
    if camera.port() == 0 || timeout.is_zero() || timeout > Duration::from_secs(30) {
        return Err(invalid_input("invalid target port or TCP probe timeout"));
    }
    let stream = TcpStream::connect_timeout(&camera, timeout)?;
    Ok(ConnectionSummary {
        camera,
        local: stream.local_addr()?,
        tcp_connected: true,
        cms_commands_sent: 0,
        authenticated: false,
        mount_execution_verified: false,
    })
}
