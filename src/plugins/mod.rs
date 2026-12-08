pub mod acidex;

pub use acidex::{AcidexPayload, OsProfile};
use http::header::{HeaderMap, HeaderName, HeaderValue};
use std::net::SocketAddr;

#[derive(Debug, Clone)]
pub struct FlowInfo {
    pub src_addr: Option<SocketAddr>,
    pub dst_host: String,
    pub dst_port: u16,
}

pub trait FlowMetadataProvider: Send + Sync {
    fn append_headers(&self, flow: &FlowInfo, headers: &mut HeaderMap);
}

#[derive(Debug, Clone, Default)]
pub struct DefaultAcidexProvider {
    pub payload: AcidexPayload,
}

impl DefaultAcidexProvider {
    pub fn new() -> Self {
        Self {
            payload: AcidexPayload::default(),
        }
    }

    pub fn with_profile(profile: OsProfile) -> Self {
        Self {
            payload: AcidexPayload::with_profile(profile),
        }
    }
}

/// Best-effort detection of the machine's primary private IPv4 address
/// (used for the `x-acidex-network-private-ip` telemetry header).
fn local_private_ip() -> Option<String> {
    static CACHE: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    CACHE
        .get_or_init(|| {
            let s = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
            s.connect("8.8.8.8:80").ok()?;
            Some(s.local_addr().ok()?.ip().to_string())
        })
        .clone()
}

impl FlowMetadataProvider for DefaultAcidexProvider {
    fn append_headers(&self, _flow: &FlowInfo, headers: &mut HeaderMap) {
        let h = &self.payload.acidex;
        let mut insert_str = |k: &'static str, v: &str| {
            let name = HeaderName::from_static(k);
            if let Ok(val) = HeaderValue::from_str(v) {
                headers.insert(name, val);
            }
        };

        insert_str("x-acidex-client-name", &h.client.name);
        insert_str("x-acidex-client-version", &h.client.version);
        insert_str("x-acidex-client-platform", &h.client.platform);
        insert_str("x-acidex-client-global-udid", &h.client.global_udid);
        insert_str("x-acidex-client-te-machine-id", &h.system.udid);
        insert_str("x-acidex-os-name", &h.os.name);
        insert_str("x-acidex-os-version", &h.os.version);
        insert_str("x-acidex-os-arch", &h.os.arch);
        insert_str("x-acidex-os-platform", &h.os.platform);
        insert_str("x-acidex-os-sub-platform", &h.os.platform);
        insert_str("x-acidex-system-hostname", &h.system.hostname);
        insert_str("x-acidex-system-vendor", &h.system.hardware_vendor);
        insert_str("x-acidex-system-model", &h.system.hardware_model);
        insert_str("x-acidex-system-serial", &h.system.hardware_serial);
        insert_str("x-acidex-user-logon-user-count", "1");
        if let Some(ip) = local_private_ip() {
            insert_str("x-acidex-network-private-ip", &ip);
        }
        insert_str("x-zta-network-fingerprints-matched", "false");
    }
}
