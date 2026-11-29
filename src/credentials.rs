//! Explicit CMS credentials only. Never serialize or debug-print this type.

use std::{
    fs::{self, File},
    io::{self, Read},
    path::Path,
};

use serde::Deserialize;

use crate::invalid_input;

const FILE_LIMIT: u64 = 4096;

/// Two NUL-padded fields, matching the reference CLI's ordinary login exchange.
/// There are no built-in usernames or passwords.
pub struct CmsCredentials {
    payload: [u8; 40],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialInput {
    username: String,
    password: String,
}

impl CmsCredentials {
    /// Read a bounded, private regular file. Errors never contain field values.
    pub fn from_file(path: &Path) -> io::Result<Self> {
        Self::from_json(&read_private_file(path)?)
    }

    fn from_json(bytes: &[u8]) -> io::Result<Self> {
        let input = parse_credentials(bytes)?;
        Self::new(&input.username, &input.password)
    }

    /// Validate and encode explicit strings using the same policy as from_file.
    /// Errors contain no credential values; each 20-byte field retains a NUL.
    pub fn new(username: &str, password: &str) -> io::Result<Self> {
        for field in [username, password] {
            // Keep a terminating NUL even if the peer treats these as C strings.
            // This is a conservative local policy, not the firmware's maximum.
            if field.is_empty()
                || field.len() > 19
                || !field.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
            {
                return Err(invalid_input(
                    "each credential must contain 1..19 printable ASCII bytes",
                ));
            }
        }
        let mut payload = [0; 40];
        payload[..username.len()].copy_from_slice(username.as_bytes());
        payload[20..20 + password.len()].copy_from_slice(password.as_bytes());
        Ok(Self { payload })
    }

    pub(crate) fn payload(&self) -> &[u8; 40] {
        &self.payload
    }
}

pub(crate) fn read_private_file(path: &Path) -> io::Result<Vec<u8>> {
    let before = fs::symlink_metadata(path)?;
    if !before.is_file() {
        return Err(invalid_input(
            "credentials must be a regular file, not a symlink",
        ));
    }
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > FILE_LIMIT {
        return Err(invalid_input(
            "credentials must be a regular file of at most 4096 bytes",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if before.dev() != metadata.dev() || before.ino() != metadata.ino() {
            return Err(invalid_input("credentials file changed while opening"));
        }
        if metadata.permissions().mode() & 0o077 != 0 {
            return Err(invalid_input(
                "credentials file must not permit group or other access",
            ));
        }
    }
    let mut bytes = Vec::new();
    file.take(FILE_LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() > FILE_LIMIT as usize {
        return Err(invalid_input("credentials file exceeds 4096 bytes"));
    }
    Ok(bytes)
}

fn parse_credentials(bytes: &[u8]) -> io::Result<CredentialInput> {
    serde_json::from_slice(bytes)
        .map_err(|_| invalid_input("credentials JSON requires only username and password strings"))
}

/// NAS credentials use the firmware field widths. Character allowlisting is
/// temporarily disabled; embedded NUL remains invalid for the wire fields.
/// Do not serialize or debug-print credentials.
pub struct NasCredentials {
    pub(crate) username: String,
    pub(crate) password: String,
}

impl NasCredentials {
    pub fn from_file(path: &Path) -> io::Result<Self> {
        let input = parse_credentials(&read_private_file(path)?)?;
        Self::new(input.username, input.password)
    }

    pub fn new(username: String, password: String) -> io::Result<Self> {
        for field in [&username, &password] {
            if field.is_empty() || field.len() > 32 || field.as_bytes().contains(&0) {
                return Err(invalid_input(
                    "NAS credentials require 1..32 bytes and no NUL byte",
                ));
            }
        }
        Ok(Self { username, password })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_two_terminated_fields_without_defaults() {
        let credentials =
            CmsCredentials::from_json(br#"{"username":"lab-user","password":"lab-pass"}"#).unwrap();
        assert_eq!(&credentials.payload[..8], b"lab-user");
        assert!(credentials.payload[8..20].iter().all(|&byte| byte == 0));
        assert_eq!(&credentials.payload[20..28], b"lab-pass");
        assert!(credentials.payload[28..].iter().all(|&byte| byte == 0));
    }

    #[test]
    fn rejects_missing_unknown_empty_control_unicode_and_overlong_fields() {
        for input in [
            r#"{"username":"user"}"#,
            r#"{"username":"user","password":"secret-marker","extra":true}"#,
            r#"{"username":"","password":"secret-marker"}"#,
            r#"{"username":"user","password":"secret-marker\u0000"}"#,
            r#"{"username":"user","password":"パスワード"}"#,
            r#"{"username":"12345678901234567890","password":"secret-marker"}"#,
        ] {
            let error = CmsCredentials::from_json(input.as_bytes()).err().unwrap();
            assert!(!error.to_string().contains("secret-marker"));
        }
    }

    #[test]
    fn accepts_nineteen_bytes_and_printable_password_characters() {
        let credentials = CmsCredentials::from_json(
            br#"{"username":"1234567890123456789","password":"a b!$&;"}"#,
        )
        .unwrap();
        assert_eq!(credentials.payload[19], 0);
        assert_eq!(credentials.payload[39], 0);
    }

    #[test]
    fn string_constructor_matches_json_encoding_and_nul_padding() {
        for (username, password) in [("lab-user", "lab-pass"), ("1234567890123456789", "a b!$&;")] {
            let direct = CmsCredentials::new(username, password).unwrap();
            let json = serde_json::to_vec(
                &serde_json::json!({"username": username, "password": password}),
            )
            .unwrap();
            let parsed = CmsCredentials::from_json(&json).unwrap();
            assert_eq!(direct.payload, parsed.payload);
            assert_eq!(direct.payload[19], 0);
            assert_eq!(direct.payload[39], 0);
        }
    }

    #[test]
    fn string_constructor_rejects_invalid_fields_with_identical_redacted_errors() {
        for value in [
            "",
            "12345678901234567890",
            "secret-marker\0",
            "secret-marker\n",
            "日本語",
            "\u{7f}",
        ] {
            for username_field in [false, true] {
                let (username, password) = if username_field {
                    (value, "secret-marker")
                } else {
                    ("user", value)
                };
                let direct = CmsCredentials::new(username, password).err().unwrap();
                let json = serde_json::to_vec(
                    &serde_json::json!({"username": username, "password": password}),
                )
                .unwrap();
                let parsed = CmsCredentials::from_json(&json).err().unwrap();
                assert_eq!(direct.kind(), parsed.kind());
                assert_eq!(direct.to_string(), parsed.to_string());
                assert!(!direct.to_string().contains("secret-marker"));
            }
        }
    }
}
