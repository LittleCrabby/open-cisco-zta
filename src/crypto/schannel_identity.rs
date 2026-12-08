//! Windows-only client identity backed by certificates stored in the Windows
//! certificate store (typically the Cisco Secure Client ZTNA certificate whose
//! private key is protected by the TPM / Platform Crypto Provider).
//!
//! The private key is *not exportable*, so it cannot be turned into a PEM file
//! for OpenSSL. Instead we use Schannel (Windows' native TLS stack) which uses
//! the key in place via CNG. This module locates the certificate, builds a
//! Schannel client credential bound to it, and establishes an async TLS stream
//! (via `tokio-schannel`) suitable for the HTTP/2 data plane and control plane.

use anyhow::{bail, Context, Result};
use schannel::cert_context::{CertContext, HashAlgorithm};
use schannel::cert_store::CertStore;
use schannel::schannel_cred::{Direction, SchannelCred};
use schannel::tls_stream;
use tokio::net::TcpStream;
use tokio_schannel::{TlsConnector, TlsStream};

/// Subject CN prefix of the Cisco ZTNA certificate.
const ZTNA_CN_PREFIX: &str = "urn:cisco:sse:ztna:deviceid:";

/// Locate a Cisco ZTNA client certificate in `LocalMachine\MY`.
///
/// When `device_id` is set, only a certificate whose subject CN ends with that
/// device id is accepted; otherwise any ZTNA certificate is eligible. A
/// currently time-valid certificate is preferred.
pub fn find_ztna_cert(device_id: Option<&str>) -> Result<CertContext> {
    let store = CertStore::open_local_machine("MY")
        .context("Failed to open LocalMachine\\MY certificate store")?;

    let mut best: Option<(CertContext, bool)> = None; // (cert, time_valid)

    for cert in store.certs() {
        // schannel has no subject-name accessor; parse the CN from DER via OpenSSL.
        let cn = match openssl::x509::X509::from_der(cert.to_der()).ok().and_then(|x| {
            x.subject_name()
                .entries()
                .find(|e| e.object().nid() == openssl::nid::Nid::COMMONNAME)
                .and_then(|e| e.data().to_string().ok())
        }) {
            Some(cn) => cn,
            None => continue,
        };
        if !cn.starts_with(ZTNA_CN_PREFIX) {
            continue;
        }
        if let Some(id) = device_id {
            if !cn.ends_with(id) {
                continue;
            }
        }
        let valid = cert.is_time_valid().unwrap_or(false);
        match &best {
            None => best = Some((cert, valid)),
            Some((_, best_valid)) => {
                if valid && !*best_valid {
                    best = Some((cert, valid));
                }
            }
        }
    }

    match best {
        Some((cert, true)) => Ok(cert),
        Some((_, false)) => bail!("Found a Cisco ZTNA certificate but it is not time-valid"),
        None => match device_id {
            Some(id) => bail!(
                "No Cisco ZTNA certificate for device id {} found in LocalMachine\\MY",
                id
            ),
            None => bail!("No Cisco ZTNA certificate found in LocalMachine\\MY"),
        },
    }
}

/// Build a Schannel client credential bound to the given certificate.
///
/// No protocol restriction is applied (Windows negotiates TLS 1.2/1.3). An
/// explicit TLS 1.2 restriction was observed to fail with
/// `SEC_E_UNSUPPORTED_FUNCTION` for TPM-backed keys.
pub fn client_credential(cert: CertContext) -> Result<SchannelCred> {
    let mut builder = SchannelCred::builder();
    builder.cert(cert);
    builder
        .acquire(Direction::Outbound)
        .context("Failed to acquire Schannel client credential for ZTNA certificate")
}

/// Establish an async mTLS connection over an already-connected TCP stream,
/// using a certificate-store identity and requesting the given ALPN protocol
/// (e.g. `b"h2"` or `b"http/1.1"`).
///
/// The caller owns the TCP connection so that socket options (TCP_NODELAY,
/// keepalive) applied before the TLS handshake are preserved — the TPM-backed
/// handshake can be slow, so reusing the tuned socket matters.
pub async fn connect(
    cert: CertContext,
    tcp: TcpStream,
    host: &str,
    alpn: &[u8],
) -> Result<TlsStream<TcpStream>> {
    let cred = client_credential(cert)?;
    let mut builder = tls_stream::Builder::new();
    builder.domain(host);
    if !alpn.is_empty() {
        builder.request_application_protocols(&[alpn]);
    }
    let mut connector = TlsConnector::new(builder);
    connector
        .connect(cred, tcp)
        .await
        .context("Schannel mTLS handshake with Cisco proxy failed")
}

/// Return whether a usable certificate-store identity is available.
pub fn identity_available() -> bool {
    find_ztna_cert(None).is_ok()
}

/// SHA-1 fingerprint as hex, for diagnostics.
#[allow(dead_code)]
pub fn cert_fingerprint_hex(cert: &CertContext) -> String {
    match cert.fingerprint(HashAlgorithm::sha1()) {
        Ok(f) => f.iter().map(|b| format!("{:02X}", b)).collect(),
        Err(_) => String::new(),
    }
}

/// Everything needed to drive an ACME ztna-c-renew renewal with the official
/// client certificate: the leaf DER, its device id, and the CNG key
/// container/provider that backs its (non-exportable) private key.
pub struct ZtnaCngIdentity {
    pub leaf_der: Vec<u8>,
    pub device_id: String,
    pub key_container: String,
    pub key_provider: String,
}

#[cfg(windows)]
pub fn locate_ztna_cng_identity(device_id: Option<&str>) -> Result<ZtnaCngIdentity> {
    use windows_sys::Win32::Security::Cryptography::{
        CertCloseStore, CertEnumCertificatesInStore, CertGetCertificateContextProperty,
        CertOpenStore, CERT_KEY_PROV_INFO_PROP_ID, CERT_SYSTEM_STORE_LOCAL_MACHINE,
        CRYPT_KEY_PROV_INFO,
    };

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }
    fn pwstr_to_string(p: *mut u16) -> String {
        if p.is_null() {
            return String::new();
        }
        unsafe {
            let mut len = 0usize;
            while *p.add(len) != 0 {
                len += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
        }
    }

    // CERT_STORE_PROV_SYSTEM ("System") expects a UNICODE store name in pvPara
    // (the ANSI-name variant is CERT_STORE_PROV_SYSTEM_A) restricted to the
    // local-machine store location.
    let store_name = wide("My");
    let hstore = unsafe {
        CertOpenStore(
            b"System\0".as_ptr(),
            0,
            0usize, // HCRYPTPROV_LEGACY
            CERT_SYSTEM_STORE_LOCAL_MACHINE,
            store_name.as_ptr() as *const core::ffi::c_void,
        )
    };
    if hstore.is_null() {
        bail!("Failed to open LocalMachine\\MY store ({:x})", unsafe {
            windows_sys::Win32::Foundation::GetLastError()
        });
    }

    let mut best: Option<ZtnaCngIdentity> = None;

    let mut ctx: *const windows_sys::Win32::Security::Cryptography::CERT_CONTEXT =
        std::ptr::null();
    loop {
        ctx = unsafe { CertEnumCertificatesInStore(hstore, ctx) };
        if ctx.is_null() {
            break;
        }

        let (der, cn) = unsafe {
            let der = std::slice::from_raw_parts((*ctx).pbCertEncoded, (*ctx).cbCertEncoded as usize)
                .to_vec();
            let cn = openssl::x509::X509::from_der(&der)
                .ok()
                .and_then(|x| {
                    x.subject_name()
                        .entries()
                        .find(|e| e.object().nid() == openssl::nid::Nid::COMMONNAME)
                        .and_then(|e| e.data().to_string().ok())
                })
                .unwrap_or_default();
            (der, cn)
        };

        if !cn.starts_with(ZTNA_CN_PREFIX) {
            continue;
        }
        if let Some(id) = device_id {
            if !cn.ends_with(id) {
                continue;
            }
        }

        // CERT_KEY_PROV_INFO_PROP_ID -> CRYPT_KEY_PROV_INFO {container, provider}
        let mut needed = 0u32;
        let has_prop = unsafe {
            CertGetCertificateContextProperty(
                ctx,
                CERT_KEY_PROV_INFO_PROP_ID,
                std::ptr::null_mut(),
                &mut needed,
            )
        };
        if has_prop == 0 || needed == 0 {
            continue;
        }
        let mut buf = vec![0u8; needed as usize];
        let ok = unsafe {
            CertGetCertificateContextProperty(
                ctx,
                CERT_KEY_PROV_INFO_PROP_ID,
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                &mut needed,
            )
        };
        if ok == 0 {
            continue;
        }
        let info = unsafe { &*(buf.as_ptr() as *const CRYPT_KEY_PROV_INFO) };
        let container = pwstr_to_string(info.pwszContainerName);
        let provider = pwstr_to_string(info.pwszProvName);
        if container.is_empty() {
            continue;
        }

        let device = cn.trim_start_matches(ZTNA_CN_PREFIX).to_string();
        let x = match openssl::x509::X509::from_der(&der) {
            Ok(x) => x,
            Err(_) => continue,
        };
        let now = openssl::asn1::Asn1Time::days_from_now(0).unwrap();
        let time_valid = x.not_before() <= now && now <= x.not_after();
        if !time_valid {
            continue;
        }

        // Among time-valid candidates prefer the most recently issued one
        // (largest notBefore): re-enrollment leaves several valid certificates
        // in the store, and only the newest carries the identifiers of the
        // enrollment that is still recognized server-side.
        let prefer = match &best {
            None => true,
            Some(b) => match openssl::x509::X509::from_der(&b.leaf_der) {
                Ok(b_x) => {
                    x.not_before().partial_cmp(b_x.not_before())
                        == Some(std::cmp::Ordering::Greater)
                }
                Err(_) => true,
            },
        };
        if prefer {
            best = Some(ZtnaCngIdentity {
                leaf_der: der,
                device_id: device,
                key_container: container,
                key_provider: provider,
            });
        }
    }
    unsafe { CertCloseStore(hstore, 0) };

    match best {
        Some(id) => Ok(id),
        None => bail!("No Cisco ZTNA certificate with a CNG private key found in LocalMachine\\MY"),
    }
}

/// Find the issuing (intermediate) certificate DER for the given leaf among
/// the local-machine certificate stores. Cryptographic issuer verification
/// first (`issued()`), with a subject/issuer DN-hash fallback.
pub fn find_issuer_der(leaf_der: &[u8]) -> Result<Vec<u8>> {
    use openssl::x509::X509VerifyResult;

    let leaf = openssl::x509::X509::from_der(leaf_der)
        .context("Failed to parse leaf certificate DER")?;

    const STORES: &[&str] = &["CA", "MY", "Root"];
    let mut dn_fallback: Option<Vec<u8>> = None;

    for store_name in STORES {
        let store = match CertStore::open_local_machine(store_name) {
            Ok(s) => s,
            Err(_) => continue,
        };
        for cert in store.certs() {
            let der = cert.to_der().to_vec();
            let cand = match openssl::x509::X509::from_der(&der) {
                Ok(c) => c,
                Err(_) => continue,
            };
            if cand == leaf {
                continue;
            }
            // Strongest match: candidate actually signed the leaf.
            if cand.issued(&leaf) == X509VerifyResult::OK {
                return Ok(der);
            }
            // Fallback: candidate subject DN == leaf issuer DN (name-hash).
            if dn_fallback.is_none()
                && cand.subject_name_hash() == leaf.issuer_name_hash()
            {
                dn_fallback = Some(der);
            }
        }
    }

    match dn_fallback {
        Some(d) => Ok(d),
        None => bail!(
            "No issuer certificate found in LocalMachine stores (CA/MY/Root); \
             pass --intermediate-cert PEM manually"
        ),
    }
}
