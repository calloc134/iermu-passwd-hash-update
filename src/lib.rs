//! Bounded ordinary CMS login and typed CIFS settings.
//! Login and mount completion remain unverified by a configuration acceptance.

pub mod cms;
pub mod credentials;
pub mod nas;

use std::{io, net::IpAddr};

pub fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

pub fn validate_unicast(ip: IpAddr) -> io::Result<()> {
    if ip.is_unspecified() || ip.is_multicast() || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
    {
        return Err(invalid_input("a single unicast IP address is required"));
    }
    Ok(())
}
