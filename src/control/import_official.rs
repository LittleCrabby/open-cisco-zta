//! Import enrollment state and cached ZTNA config from an installed official
//! Cisco Secure Client, reusing its Windows certificate-store (TPM-protected)
//! client certificate for mTLS instead of issuing a new one via ACME.
//!
//! The official client's certificate private key is generated in the TPM /
//! Platform Crypto Provider and is not exportable. It can, however, be used in
//! place through Schannel (see `crypto::schannel_identity`). By importing the
//! official enrollment metadata and marking `cert_source = "windows-store"`,
//! the data plane and ConfigSync will present that certificate for mTLS.

use anyhow::{Context, Result};
#[cfg(not(target_os = "windows"))]
use anyhow::bail;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::{ConfigManager, EnrollmentState, ZtnaConfigWrapper};

/// Result of a successful import, for CLI display.
pub struct ImportOutcome {
    pub enrollment_source: PathBuf,
    pub config_source: Option<PathBuf>,
    pub org_id: String,
    pub user_id: String,
    pub ztna_device_id: String,
    pub cert_fingerprint: Option<String>,
    pub resource_count: usize,
}

/// Default locations where the official Cisco Secure Client stores its ZTNA
/// enrollment state and cached config.
fn official_enrollment_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    #[cfg(target_os = "windows")]
    if let Ok(pd) = std::env::var("ProgramData") {
        dirs.push(
            PathBuf::from(pd)
                .join("Cisco")
                .join("Cisco Secure Client")
                .join("ZTA")
                .join("enrollments"),
        );
    }
    #[cfg(not(target_os = "windows"))]
    dirs.push(PathBuf::from("/opt/cisco/secureclient/zta/enrollments"));
    dirs
}

/// Pick the most recently modified `*.json` in a directory (excluding
/// subdirectories). When `prefer_stem` is set, a file with that stem wins.
fn newest_json(dir: &Path, prefer_stem: Option<&str>) -> Result<PathBuf> {
    let entries = fs::read_dir(dir)
        .with_context(|| format!("Failed to read official directory {:?}", dir))?;
    let mut candidates: Vec<(std::time::SystemTime, PathBuf)> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() || path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        if let Some(stem) = prefer_stem {
            if path.file_stem().and_then(|s| s.to_str()) == Some(stem) {
                return Ok(path);
            }
        }
        let modified = entry
            .metadata()
            .and_then(|m| m.modified())
            .unwrap_or(std::time::UNIX_EPOCH);
        candidates.push((modified, path));
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0));
    candidates
        .into_iter()
        .next()
        .map(|(_, p)| p)
        .with_context(|| format!("No *.json enrollment file found in {:?}", dir))
}

/// Read a field from the official enrollment JSON accepting either a JSON
/// string or a number (the official client stores timestamps/intervals as
/// numbers while our schema uses `Option<String>`).
fn flexible_string(v: &Value, key: &str) -> Option<String> {
    match v.get(key) {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        Some(Value::Bool(b)) => Some(b.to_string()),
        _ => None,
    }
}

fn required_string(v: &Value, key: &str) -> Result<String> {
    flexible_string(v, key)
        .with_context(|| format!("Official enrollment is missing required field '{}'", key))
}

/// Locate and validate the official ZTNA certificate in the Windows
/// certificate store, matching the imported device id. On non-Windows
/// platforms this import path is not supported (no Schannel / TPM store).
fn verify_store_identity(device_id: &str) -> Result<Option<String>> {
    #[cfg(target_os = "windows")]
    {
        let cert = crate::crypto::schannel_identity::find_ztna_cert(Some(device_id))
            .context("No matching Cisco ZTNA certificate in LocalMachine\\MY store")?;
        Ok(Some(
            crate::crypto::schannel_identity::cert_fingerprint_hex(&cert),
        ))
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = device_id;
        bail!(
            "import-official requires Windows: the official client certificate is \
             protected by the Windows certificate store (TPM) and can only be used \
             through Schannel on Windows."
        )
    }
}

/// Import official enrollment + cached config into the local config directory.
pub fn import(mgr: &ConfigManager, enrollment: Option<PathBuf>, config: Option<PathBuf>) -> Result<ImportOutcome> {
    // --- 1. Locate the official enrollment file ---
    let enrollment_path = match enrollment {
        Some(p) => p,
        None => {
            let mut found = None;
            for dir in official_enrollment_dirs() {
                if dir.is_dir() {
                    if let Ok(p) = newest_json(&dir, None) {
                        found = Some(p);
                        break;
                    }
                }
            }
            found.context(
                "Could not auto-detect an official Cisco Secure Client enrollment. \
                 Install/register the official client, or pass --enrollment <path>.",
            )?
        }
    };

    let raw = fs::read_to_string(&enrollment_path)
        .with_context(|| format!("Failed to read {:?}", enrollment_path))?;
    // Tolerate a UTF-8 BOM if present.
    let raw = raw.trim_start_matches('\u{feff}');
    let v: Value = serde_json::from_str(raw)
        .with_context(|| format!("Failed to parse official enrollment JSON {:?}", enrollment_path))?;

    // --- 2. Map fields into our EnrollmentState ---
    let org_id = required_string(&v, "org_id")?;
    let user_id = required_string(&v, "user_id")?;
    let ztna_device_id = required_string(&v, "ztna_device_id")?;
    let config_sync_url = required_string(&v, "config_sync_url")?;

    // client cert/key files are intentionally cleared so the data plane and
    // ConfigSync fall back to the Windows certificate-store identity.
    let state = EnrollmentState {
        org_id: org_id.clone(),
        duo_device_id: flexible_string(&v, "duo_device_id"),
        ztna_device_id: ztna_device_id.clone(),
        dha_base_url: flexible_string(&v, "dha_base_url"),
        user_id: user_id.clone(),
        label: flexible_string(&v, "label")
            .or_else(|| Some(format!("Imported from official Cisco Secure Client"))),
        enrollment_type: flexible_string(&v, "type")
            .or_else(|| Some("CiscoSecureAccess".to_string())),
        local_uid: flexible_string(&v, "local_uid"),
        enrollment_time: flexible_string(&v, "enrollment_time"),
        config_sync_url: config_sync_url.clone(),
        config_etag: flexible_string(&v, "config_etag"),
        config_hash: flexible_string(&v, "config_hash"),
        config_sync_interval: flexible_string(&v, "config_sync_interval"),
        last_config_sync_success_time: flexible_string(&v, "last_config_sync_success_time"),
        choice_id: flexible_string(&v, "choice_id"),
        certificate_expiration_time: flexible_string(&v, "certificate_expiration_time"),
        certificate_state: flexible_string(&v, "certificate_state")
            .or_else(|| Some("Ok".to_string())),
        client_cert_file: None,
        client_key_file: None,
        acme_dir_url: flexible_string(&v, "acme_dir_url"),
        client_cert_alias: flexible_string(&v, "client_cert_alias"),
        os_profile: Some("windows".to_string()),
        cert_source: Some("windows-store".to_string()),
    };

    // --- 3. Verify the certificate-store identity exists for this device ---
    let cert_fingerprint = verify_store_identity(&ztna_device_id)?;

    // --- 4. Save enrollment.json locally ---
    mgr.save_enrollment(&state)
        .context("Failed to save imported enrollment.json")?;

    // --- 5. Import the official cached ztnaConfig into local ztna_config.json ---
    let mut config_source = None;
    let mut resource_count = 0usize;
    let config_path = match config {
        Some(p) => Some(p),
        None => {
            let stem = enrollment_path
                .file_stem()
                .and_then(|s| s.to_str())
                .map(|s| s.to_string());
            let mut found = None;
            for dir in official_enrollment_dirs() {
                let cached = dir.join("cached_configs");
                if cached.is_dir() {
                    if let Ok(p) = newest_json(&cached, stem.as_deref()) {
                        found = Some(p);
                        break;
                    }
                }
            }
            found
        }
    };

    if let Some(cp) = config_path {
        let craw = fs::read_to_string(&cp)
            .with_context(|| format!("Failed to read official config {:?}", cp))?;
        let craw = craw.trim_start_matches('\u{feff}');
        let wrapper: ZtnaConfigWrapper = serde_json::from_str(craw)
            .with_context(|| format!("Failed to parse official ztnaConfig {:?}", cp))?;
        resource_count = wrapper.ztna_config.resource_configs.len();
        mgr.save_ztna_config(&wrapper.ztna_config)
            .context("Failed to save imported ztna_config.json")?;
        config_source = Some(cp);
    }

    Ok(ImportOutcome {
        enrollment_source: enrollment_path,
        config_source,
        org_id,
        user_id,
        ztna_device_id,
        cert_fingerprint,
        resource_count,
    })
}
