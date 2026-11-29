//! CIFS-only NAS configuration for the analyzed firmware and local input policy.

use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
};

use serde::Serialize;

use crate::{credentials::NasCredentials, invalid_input, validate_unicast};

pub const CIFS_NAS_COMMAND: [u8; 2] = [0x4b, 0x3e];
pub const CIFS_NAS_PAYLOAD_LEN: usize = 142;

/// Immutable validated configuration. No raw flags, independent numeric IP,
/// NFS selection, arbitrary options, defaults or guest credentials.
/// Intentionally neither Debug nor Serialize: the payload contains secrets.
pub struct CifsNasConfig {
    server: Ipv4Addr,
    shared_path: String,
    capacity_units: u32,
    credentials: NasCredentials,
}

impl CifsNasConfig {
    pub fn new(
        server: Ipv4Addr,
        shared_path: String,
        capacity_units: u32,
        credentials: NasCredentials,
    ) -> io::Result<Self> {
        validate_unicast(server.into())?;
        if shared_path.is_empty() || shared_path.len() > 50 || shared_path.as_bytes().contains(&0) {
            return Err(invalid_input(
                "CIFS shared path requires 1..50 bytes and no NUL byte",
            ));
        }
        // The firmware compares this as signed and requires > 1 before mount.
        if !(2..=i32::MAX as u32).contains(&capacity_units) {
            return Err(invalid_input("NAS capacity units must be in 2..2147483647"));
        }
        Ok(Self {
            server,
            shared_path,
            capacity_units,
            credentials,
        })
    }

    pub fn encode(&self) -> [u8; CIFS_NAS_PAYLOAD_LEN] {
        let mut payload = [0; CIFS_NAS_PAYLOAD_LEN];
        payload[0] = 0x81;
        put_string(&mut payload[1..34], &self.credentials.username);
        put_string(&mut payload[34..67], &self.credentials.password);
        put_string(&mut payload[67..118], &self.shared_path);
        put_string(&mut payload[118..134], &self.server.to_string());
        payload[134..138].copy_from_slice(&self.server.octets());
        payload[138..142].copy_from_slice(&self.capacity_units.to_be_bytes());
        payload
    }

    /// Decodes only this helper's canonical safe CIFS subset, not arbitrary FW
    /// structures. Requires terminated, zero-padded fields and matching IPs.
    pub fn decode(payload: &[u8]) -> io::Result<Self> {
        let result = (|| {
            if payload.len() != CIFS_NAS_PAYLOAD_LEN || payload[0] != 0x81 {
                return Err(invalid_input("unsupported CIFS payload"));
            }
            let credentials = NasCredentials::new(
                get_string(&payload[1..34])?.to_owned(),
                get_string(&payload[34..67])?.to_owned(),
            )?;
            let server_text = get_string(&payload[118..134])?;
            let server =
                Ipv4Addr::from(<[u8; 4]>::try_from(&payload[134..138]).expect("length checked"));
            if server.to_string() != server_text {
                return Err(invalid_input("inconsistent CIFS server fields"));
            }
            let config = Self::new(
                server,
                get_string(&payload[67..118])?.to_owned(),
                u32::from_be_bytes(payload[138..142].try_into().expect("length checked")),
                credentials,
            )?;
            if config.encode() != payload {
                return Err(invalid_input("noncanonical CIFS payload"));
            }
            Ok(config)
        })();
        result.map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid CIFS NAS configuration payload",
            )
        })
    }
}

fn put_string(field: &mut [u8], value: &str) {
    field[..value.len()].copy_from_slice(value.as_bytes());
}

fn get_string(field: &[u8]) -> io::Result<&str> {
    let end = field
        .iter()
        .position(|&byte| byte == 0)
        .ok_or_else(|| invalid_input("unterminated CIFS field"))?;
    if field[end..].iter().any(|&byte| byte != 0) {
        return Err(invalid_input("nonzero CIFS field padding"));
    }
    std::str::from_utf8(&field[..end]).map_err(|_| invalid_input("invalid CIFS text"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CifsNasRejection {
    General,
    InvalidRequest,
    LoginRequired,
    PermissionOrPrerequisite,
    Unclassified(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CifsNasReply {
    /// Prefix/full echo accepted for asynchronous processing, not a completed mount.
    Accepted,
    Rejected(CifsNasRejection),
}

impl CifsNasReply {
    /// Header length is BE; ffXX denotes a payload-free status, never a length.
    pub fn decode(header: [u8; 4], payload: &[u8]) -> io::Result<Self> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidData, "invalid CIFS NAS response");
        if header[..2] != CIFS_NAS_COMMAND {
            return Err(invalid());
        }
        if header[2] == 0xff {
            if !payload.is_empty() {
                return Err(invalid());
            }
            return Ok(Self::Rejected(match header[3] {
                1 => CifsNasRejection::General,
                3 => CifsNasRejection::InvalidRequest,
                9 => CifsNasRejection::LoginRequired,
                10 => CifsNasRejection::PermissionOrPrerequisite,
                code => CifsNasRejection::Unclassified(code),
            }));
        }
        match usize::from(u16::from_be_bytes([header[2], header[3]])) {
            // Analyzed firmware returns 1 from the NAS dispatcher; the wrapper
            // uses that return value as the response length and echoes flags.
            1 if payload == [0x81] => Ok(Self::Accepted),
            CIFS_NAS_PAYLOAD_LEN => {
                CifsNasConfig::decode(payload)?;
                Ok(Self::Accepted)
            }
            _ => Err(invalid()),
        }
    }
}

pub struct NasIntent {
    pub camera: SocketAddr,
    pub server: Ipv4Addr,
    pub shared_path: String,
    pub username: Option<String>,
}

#[derive(Serialize)]
pub struct ValidationSummary {
    pub camera: SocketAddr,
    pub server: Ipv4Addr,
    pub share: String,
    pub subpath: Option<String>,
    pub username_present: bool,
    pub local_policy_validated: bool,
    pub wire_layout_verified: bool,
    pub network_requests_sent: u8,
}

impl NasIntent {
    pub fn validate(&self) -> io::Result<ValidationSummary> {
        validate_unicast(self.camera.ip())?;
        validate_unicast(self.server.into())?;
        if self.camera.port() == 0 {
            return Err(invalid_input("camera port must be nonzero"));
        }
        // Same non-truncating field limits as the typed CIFS encoder.
        if self.shared_path.is_empty()
            || self.shared_path.len() > 50
            || self.shared_path.as_bytes().contains(&0)
        {
            return Err(invalid_input(
                "shared path requires 1..50 bytes and no NUL byte",
            ));
        }
        if let Some(username) = &self.username
            && (username.is_empty() || username.len() > 32 || username.as_bytes().contains(&0))
        {
            return Err(invalid_input(
                "username requires 1..32 bytes and no NUL byte",
            ));
        }
        let (share, subpath) = match self.shared_path.split_once('/') {
            Some((share, subpath)) => (share.to_owned(), Some(subpath.to_owned())),
            None => (self.shared_path.clone(), None),
        };
        Ok(ValidationSummary {
            camera: self.camera,
            server: self.server,
            share,
            subpath,
            username_present: self.username.is_some(),
            local_policy_validated: true,
            wire_layout_verified: false,
            network_requests_sent: 0,
        })
    }
}
