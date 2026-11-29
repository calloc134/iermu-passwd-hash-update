//! One ordinary CMS login exchange and one CIFS configuration request.
use std::{
    io,
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};

use clap::Parser;
use nas_cifs_probe::{
    cms::{CmsLimits, NasMountSummary, login_session},
    credentials::{CmsCredentials, NasCredentials},
    invalid_input,
    nas::CifsNasConfig,
    validate_unicast,
};

#[path = "camera-cifs/file_server.rs"]
mod file_server;

#[path = "camera-cifs/config.rs"]
mod fixed;

#[derive(Parser)]
#[command(
    name = "camera-cifs",
    about = "Serve files on port 8080 and send one CIFS NAS configuration",
    long_about = "Serve files from the files directory on port 8080 while sending one CIFS NAS configuration using embedded settings. The HTTP server stays in the foreground for one minute after camera configuration. This can change camera NAS settings. No retry or automatic restoration. Acceptance does not verify authentication, SMB mount completion or recording."
)]
struct CameraCifsCli {
    /// Camera IPv4 address (CMS TCP port 3357).
    #[arg(value_name = "CAMERA_IP")]
    camera_ip: Ipv4Addr,
    /// This machine's IPv4 address reachable by the camera (NAS server).
    #[arg(long, value_name = "IPV4", default_value = fixed::NAS_SERVER_IP)]
    nas_server_ip: Ipv4Addr,
}

struct FixedConfig<'a> {
    cms_username: &'a str,
    cms_password: &'a str,
    nas_password: &'a str,
    nas_server_ip: &'a str,
    nas_share: &'a str,
    nas_capacity_units: u32,
}

const FIXED: FixedConfig<'static> = FixedConfig {
    cms_username: fixed::CMS_USERNAME,
    cms_password: fixed::CMS_PASSWORD,
    nas_password: fixed::NAS_PASSWORD,
    nas_server_ip: fixed::NAS_SERVER_IP,
    nas_share: fixed::NAS_SHARE,
    nas_capacity_units: fixed::NAS_CAPACITY_UNITS,
};

impl FixedConfig<'_> {
    fn validate(&self) -> io::Result<(CmsCredentials, CifsNasConfig)> {
        for field in [self.cms_username, self.cms_password, self.nas_password] {
            if field.trim().is_empty() || field.contains("REPLACE_") {
                return Err(invalid_input(
                    "fixed CMS/NAS credentials are unset; replace placeholders in the build-time configuration",
                ));
            }
        }
        let cms = CmsCredentials::new(self.cms_username, self.cms_password)?;
        let server = self
            .nas_server_ip
            .parse::<Ipv4Addr>()
            .map_err(|_| invalid_input("NAS server must be an IPv4 address"))?;
        let username = format!(
            "{}{server}{}",
            fixed::NAS_USERNAME_PREFIX,
            fixed::NAS_USERNAME_SUFFIX
        );
        let nas = NasCredentials::new(username, self.nas_password.into())?;
        let config =
            CifsNasConfig::new(server, self.nas_share.into(), self.nas_capacity_units, nas)?;
        Ok((cms, config))
    }
}

// The private endpoint/limits parameters allow ephemeral loopback tests without
// exposing port, credentials or timeout as CLI arguments.
fn configure(
    camera: SocketAddr,
    fixed: &FixedConfig<'_>,
    limits: CmsLimits,
) -> io::Result<NasMountSummary> {
    validate_unicast(camera.ip())?;
    let (cms, config) = fixed.validate()?;
    let session = login_session(camera, limits, &cms, true).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "CMS login exchange failed ({:?}); no CIFS configuration request was sent",
                error.kind()
            ),
        )
    })?;
    session.request_mount(&config, true).map_err(|error| {
        // Never forward a response body or credential value to the terminal.
        let reason = if error.kind() == io::ErrorKind::PermissionDenied {
            "CIFS configuration was rejected"
        } else {
            "CIFS configuration request failed"
        };
        io::Error::new(
            error.kind(),
            format!(
                "{reason} ({:?}); device state may be unknown; no automatic resend",
                error.kind()
            ),
        )
    })
}

fn main() {
    let cli = CameraCifsCli::parse(); // Help and argument errors exit before I/O.
    let camera = SocketAddr::new(cli.camera_ip.into(), fixed::CMS_PORT);
    let nas_server_ip = cli.nas_server_ip.to_string();
    let config = FixedConfig {
        nas_server_ip: &nas_server_ip,
        ..FIXED
    };
    if let Err(error) = config.validate() {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
    let server =
        match file_server::start(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("files")) {
            Ok(server) => server,
            Err(error) => {
                eprintln!("error: {error}");
                std::process::exit(1);
            }
        };
    let result = server.run(
        Duration::from_secs(60),
        move || {
            let config = FixedConfig {
                nas_server_ip: &nas_server_ip,
                ..FIXED
            };
            configure(camera, &config, CmsLimits::default()).and_then(|summary| {
                serde_json::to_string_pretty(&summary)
                    .map_err(|_| io::Error::other("could not encode CIFS configuration summary"))
            })
        },
        |result| match result {
            Ok(json) => println!("{json}"),
            Err(error) => eprintln!("error: {error}"),
        },
    );
    if result.is_err() {
        std::process::exit(1);
    }
}

#[cfg(test)]
#[path = "../../tests/common/cifs_peer.rs"]
mod cifs_peer;
#[cfg(test)]
#[path = "camera-cifs/tests.rs"]
mod tests;
