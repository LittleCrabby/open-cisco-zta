//! Self-reported Duo SSE posture keepalive.
//!
//! Server behaviour this module relies on:
//!
//! 1. Signature: ECDSA-P256 (the TPM device key enrolled by Duo) over
//!    `SHA256(SHA256(payload_bytes))`, DER encoded.
//! 2. The server accepts ANY payload content with a valid device signature,
//!    provided that exact content was not already received within the last
//!    ~5 min (per-content replay window; accepted or rejected posts both
//!    count). A mismatching/mis-signed payload yields the misleading
//!    `400 INVALID_BASE64_PAYLOAD "Payload does not match signature"`.
//! 3. **Freshness matters**: the server-side device-online verdict — which
//!    gates every data-plane CONNECT (`403 compliance_issue` when it lapses)
//!    — only stays alive while *fresh* payload content (new
//!    `health_check_start_timestamp`) keeps arriving. Re-posting a frozen
//!    payload gets 200 on the DHA endpoint but the verdict decays after
//!    ~25 min. Duo Desktop regenerates a payload every ~35 s, so this module
//!    harvests the newest one from Duo's memory each tick (`duo_memory`)
//!    before posting; the frozen payload file is the fallback when Duo is
//!    not running.
//!
//! Configuration (all optional):
//! - `ZTA_POSTURE_DISABLE=1`      disable the loop entirely
//! - `ZTA_POSTURE_INTERVAL_SECS`  posting interval (default 320, min 310)
//! - `ZTA_POSTURE_URL`            full endpoint URL (overrides org id)
//! - `ZTA_POSTURE_ORG_ID`         Duo organisation id for the default URL
//! - `ZTA_POSTURE_PAYLOAD`        path to the frozen payload JSON
//!                                (default `<config dir>/posture_payload.json`)
//! - `ZTA_POSTURE_SIGNER`         path to `duosign.exe`
//!                                (default `<config dir>/duosign.exe`)
//! - `ZTA_POSTURE_PRIVKEY` / `ZTA_POSTURE_PUBKEY`
//!                                TPM key blob paths (default: auto-discovered
//!                                under `C:\ProgramData\open-cisco-zta\posture-keys`,
//!                                then `C:\ProgramData\Duo\Keys` as a legacy
//!                                bootstrap fallback)
//! - `ZTA_POSTURE_SIGN_MODE`     `tpm` (in-process TBS signing), `subprocess`
//!                                (duosign.exe), or `auto` (default: TPM
//!                                first, external signer as fallback)

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use serde_json::{json, Value};

/// Default posting interval: just above the ~5 min server-side replay window.
pub const DEFAULT_INTERVAL_SECS: u64 = 320;
/// Never post faster than this — rapid retries reset the replay window.
pub const MIN_INTERVAL_SECS: u64 = 310;

const ENV_DISABLE: &str = "ZTA_POSTURE_DISABLE";
const ENV_INTERVAL: &str = "ZTA_POSTURE_INTERVAL_SECS";
const ENV_URL: &str = "ZTA_POSTURE_URL";
const ENV_ORG_ID: &str = "ZTA_POSTURE_ORG_ID";
const ENV_PAYLOAD: &str = "ZTA_POSTURE_PAYLOAD";
const ENV_SIGNER: &str = "ZTA_POSTURE_SIGNER";
const ENV_PRIVKEY: &str = "ZTA_POSTURE_PRIVKEY";
const ENV_PUBKEY: &str = "ZTA_POSTURE_PUBKEY";
const ENV_SIGN_MODE: &str = "ZTA_POSTURE_SIGN_MODE";

const DEFAULT_SSE_HOST: &str = "sseposture-routing-commercial.k8s.5c10.org";

#[cfg(target_os = "windows")]
const OWN_KEYS_DIR: &str = r"C:\ProgramData\open-cisco-zta\posture-keys";
#[cfg(target_os = "windows")]
const DUO_KEYS_DIR: &str = r"C:\ProgramData\Duo\Keys";

/// Spawns the background posture self-report task (Windows only, gated on the
/// `duosign.exe` helper and a frozen payload file being available).
pub fn spawn(base_dir: PathBuf, enrollment_org_id: &str) {
    if std::env::var(ENV_DISABLE).map(|v| v == "1").unwrap_or(false) {
        tracing::info!("Posture self-report disabled via {ENV_DISABLE}=1");
        return;
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = (base_dir, enrollment_org_id);
        tracing::info!(
            "Posture self-report not started: TPM signing helper (duosign.exe) is Windows-only"
        );
    }

    #[cfg(target_os = "windows")]
    {
        let interval_secs = std::env::var(ENV_INTERVAL)
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .map(|s| s.max(MIN_INTERVAL_SECS))
            .unwrap_or(DEFAULT_INTERVAL_SECS);

        // Resolve endpoint URL: explicit env → org id env → Duo key filename →
        // enrollment org id.
        let url = resolve_url(&base_dir, enrollment_org_id);
        let Some(url) = url else {
            tracing::info!("Posture self-report not started: could not resolve Duo org id");
            return;
        };

        // Resolve payload / signer / keys before spawning so misconfigurations
        // are reported once at startup instead of every tick.
        let payload_path = std::env::var(ENV_PAYLOAD)
            .map(PathBuf::from)
            .unwrap_or_else(|_| base_dir.join("posture_payload.json"));
        let sign_mode = std::env::var(ENV_SIGN_MODE)
            .ok()
            .map(|s| s.trim().to_lowercase())
            .unwrap_or_else(|| "auto".to_string());
        let signer = resolve_signer(&base_dir);
        if sign_mode == "subprocess" && signer.is_none() {
            tracing::info!(
                "Posture self-report not started: {ENV_SIGN_MODE}=subprocess but \
                 no signing helper found (set {ENV_SIGNER} or place duosign.exe \
                 in the config directory)"
            );
            return;
        }
        let (privkey, pubkey) = match resolve_keys() {
            Ok(k) => k,
            Err(e) => {
                tracing::info!("Posture self-report not started: {e:#}");
                return;
            }
        };
        if !payload_path.exists() {
            // Bootstrap: try to harvest a fresh payload from Duo Desktop's
            // memory before giving up on a missing frozen file.
            #[cfg(target_os = "windows")]
            if let Ok(true) = crate::dataplane::duo_memory::refresh_payload_file(&payload_path) {
                tracing::info!("posture: bootstrapped payload from Duo Desktop memory");
            }
        }
        if !payload_path.exists() {
            tracing::info!(
                "Posture self-report not started: frozen payload {} missing \
                 (capture one from the Duo Desktop process, then copy it over)",
                payload_path.display()
            );
            return;
        }

        tracing::info!(
            "Posture self-report started: POST {url} every {interval_secs}s \
             (sign mode {sign_mode}, payload {})",
            payload_path.display()
        );

        tokio::spawn(async move {
            let client = match reqwest::Client::builder()
                .timeout(Duration::from_secs(25))
                .build()
            {
                Ok(c) => c,
                Err(e) => {
                    tracing::error!("posture: failed to build HTTP client: {e:#}");
                    return;
                }
            };

            let mut ticker = tokio::time::interval(Duration::from_secs(interval_secs));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut reported_txids: std::collections::HashSet<String> =
                std::collections::HashSet::new();
            loop {
                ticker.tick().await;
                // Fresh content is what keeps the server-side device-online
                // verdict alive — refresh from Duo Desktop's memory each tick
                // (best-effort; the frozen file is the fallback).
                let mut duo_provided_fresh = false;
                #[cfg(target_os = "windows")]
                match crate::dataplane::duo_memory::refresh_payload_file(&payload_path) {
                    Ok(true) => {
                        duo_provided_fresh = true;
                        tracing::info!("posture: payload refreshed from Duo Desktop memory")
                    }
                    Ok(false) => {}
                    Err(e) => {
                        tracing::debug!("posture: Duo memory refresh unavailable: {e:#}")
                    }
                }
                let mut payload_str = match frozen_payload_str(&payload_path) {
                    Ok(p) => p,
                    Err(e) => {
                        tracing::warn!("posture: {e:#}");
                        continue;
                    }
                };
                // Without Duo Desktop (or without the official agent driving it),
                // no new content arrives. Bump the freshness fields locally so the
                // verdict keeps advancing instead of decaying after ~25 minutes.
                if !duo_provided_fresh && posture_regen_enabled() {
                    match refresh_payload_freshness(&payload_str) {
                        Ok(p) => {
                            payload_str = p;
                            tracing::debug!("posture: freshness fields regenerated locally");
                        }
                        Err(e) => tracing::warn!("posture: local regeneration failed: {e:#}"),
                    }
                }
                // Attributed SSE reports: the server counts compliance only
                // for reports carrying a trigger `txid` + `reporting_identifiers`
                // (decompiled HealthCheckData schema). Harvest the agent's
                // DHA.SSE.Trigger messages from Duo Desktop memory and answer
                // every not-yet-answered one with an attributed report.
                #[cfg(target_os = "windows")]
                {
                    match crate::dataplane::duo_memory::harvest_triggers() {
                        Ok(trigs) => {
                            for t in trigs {
                                if !reported_txids.insert(t.txid.clone()) {
                                    continue;
                                }
                                match post_attributed(
                                    &client,
                                    &t,
                                    &payload_str,
                                    signer.as_deref(),
                                    &privkey,
                                    &pubkey,
                                    &sign_mode,
                                )
                                .await
                                {
                                    Ok(via) => tracing::info!(
                                        "posture: attributed report txid={} accepted via {via}",
                                        t.txid
                                    ),
                                    Err(e) => {
                                        // Allow a retry on the next tick: drop
                                        // the txid from the seen-set on failure.
                                        reported_txids.remove(&t.txid);
                                        tracing::warn!(
                                            "posture: attributed report txid={} failed: {e:#}",
                                            t.txid
                                        );
                                    }
                                }
                            }
                        }
                        Err(e) => tracing::debug!("posture: trigger harvest unavailable: {e:#}"),
                    }
                }
                // Synthetic attributed report: rebuild the counted signal
                // from the payload's own reporting_identifiers + a fresh txid.
                // Unlike the harvested-trigger path this needs no live Duo
                // Desktop or official agent — it is the basis for dropping both.
                #[cfg(target_os = "windows")]
                if std::env::var("ZTA_POSTURE_ATTRIBUTED_SYNTH")
                    .map(|v| v != "0" && v.to_lowercase() != "false")
                    .unwrap_or(true)
                {
                    match post_synthetic_attributed(
                        &client,
                        &url,
                        signer.as_deref(),
                        &privkey,
                        &pubkey,
                        &payload_str,
                        &sign_mode,
                    )
                    .await
                    {
                        Ok(via) => tracing::info!(
                            "posture: synthetic attributed report accepted via {via}"
                        ),
                        Err(e) => tracing::debug!(
                            "posture: synthetic attributed report skipped: {e:#}"
                        ),
                    }
                }
                match post_once(
                    &client,
                    &url,
                    signer.as_deref(),
                    &privkey,
                    &pubkey,
                    &payload_str,
                    &sign_mode,
                )
                .await
                {
                    Ok((via, )) => tracing::info!("posture: report accepted (200) via {via}"),
                    Err(e) => {
                        // Expected whenever Duo Desktop briefly regains its own
                        // reporting and steals the server-side baseline. Never
                        // retry faster than the replay window — the next tick
                        // will pick up any externally refreshed baseline.
                        tracing::warn!("posture: report failed: {e:#}");
                    }
                }
            }
        });
    }
}

/// Runs exactly one attestation POST (CLI entry point, `posture-post`).
///
/// This is the direct, dependency-free replacement for the DHA.SSE.Trigger
/// pipe round-trip: the agent's trigger only instructs Duo Desktop to sign a
/// fresh health payload with the per-device computer key and POST it to
/// `/v1/dha/{org}/update` — which this function does itself.
///
/// `device_id` selects the explicit Duo computer key pair
/// `privatekey-zo-<id>-<org>` / `publickey-zo-<id>-<org>` under the Duo keys
/// directory (needed for a freshly enrolled device whose keys are not the
/// auto-discovered ones).
pub async fn run_once(
    base_dir: &Path,
    enrollment_org_id: &str,
    device_id: Option<&str>,
    duo_device_id: Option<&str>,
) -> Result<&'static str> {
    let url = resolve_url(base_dir, enrollment_org_id)
        .ok_or_else(|| anyhow!("could not resolve posture URL (no org id)"))?;
    let payload_path = std::env::var(ENV_PAYLOAD)
        .map(PathBuf::from)
        .unwrap_or_else(|_| base_dir.join("posture_payload.json"));
    if !payload_path.exists() {
        #[cfg(target_os = "windows")]
        if let Ok(true) = crate::dataplane::duo_memory::refresh_payload_file(&payload_path) {
            tracing::info!("posture: payload harvested from Duo Desktop memory");
        }
    }
    let sign_mode = std::env::var(ENV_SIGN_MODE)
        .ok()
        .map(|s| s.trim().to_lowercase())
        .unwrap_or_else(|| "auto".to_string());
    let signer = resolve_signer(base_dir);

    let (privkey, pubkey) = match device_id {
        Some(id) => {
            // Our own store first, then Duo's key store (bootstrap), then the
            // config dir — all survive a Duo Desktop uninstall.
            let name_priv = format!("privatekey-zo-{id}-{enrollment_org_id}");
            let name_pub = format!("publickey-zo-{id}-{enrollment_org_id}");
            let find = |name: &str| -> Option<PathBuf> {
                let in_own = Path::new(OWN_KEYS_DIR).join(name);
                if in_own.is_file() {
                    return Some(in_own);
                }
                let in_duo = Path::new(DUO_KEYS_DIR).join(name);
                if in_duo.is_file() {
                    return Some(in_duo);
                }
                let in_cfg = base_dir.join(name);
                if in_cfg.is_file() {
                    return Some(in_cfg);
                }
                None
            };
            match (find(&name_priv), find(&name_pub)) {
                (Some(p), Some(u)) => (p, u),
                _ => bail!(
                    "computer key for device {id} not found: expected {} in {}, {} or {}",
                    name_priv,
                    OWN_KEYS_DIR,
                    DUO_KEYS_DIR,
                    base_dir.display()
                ),
            }
        }
        None => resolve_keys()?,
    };

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(25))
        .build()
        .context("failed to build HTTP client")?;
    let (via,) = post_once(
        &client,
        &url,
        signer.as_deref(),
        &privkey,
        &pubkey,
        &retargeted_payload(
            &payload_path,
            device_id,
            duo_device_id,
            enrollment_org_id,
        )?,
        &sign_mode,
    )
    .await?;
    Ok(via)
}

/// Reads the frozen payload file as a trimmed UTF-8 string.
fn frozen_payload_str(payload_path: &Path) -> Result<String> {
    let payload_bytes =
        fs::read(payload_path)
            .with_context(|| format!("failed to read frozen payload {}", payload_path.display()))?;
    Ok(String::from_utf8(payload_bytes)?
        .trim()
        .to_string())
}

/// Current local time as `yyyy-MM-dd HH:mm:ss` (Duo's payload format), via
/// the Windows local-time API. No external timestamp crate needed.
#[cfg(target_os = "windows")]
fn local_timestamp_string() -> String {
    
    #[repr(C)]
    struct SYSTEMTIME {
        wYear: u16,
        wMonth: u16,
        wDayOfWeek: u16,
        wDay: u16,
        wHour: u16,
        wMinute: u16,
        wSecond: u16,
        wMilliseconds: u16,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetLocalTime(lpSystemTime: *mut SYSTEMTIME);
    }
    let mut st = SYSTEMTIME {
        wYear: 0,
        wMonth: 0,
        wDayOfWeek: 0,
        wDay: 0,
        wHour: 0,
        wMinute: 0,
        wSecond: 0,
        wMilliseconds: 0,
    };
    unsafe { GetLocalTime(&mut st) };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
    )
}

#[cfg(not(target_os = "windows"))]
fn local_timestamp_string() -> String {
    String::new()
}

/// Set to `0` to disable local freshness regeneration (old frozen-content behaviour).
fn posture_regen_enabled() -> bool {
    std::env::var("ZTA_POSTURE_REGEN")
        .map(|v| v.trim() != "0")
        .unwrap_or(true)
}

/// Current UTC time as `yyyy-MM-dd HH:mm:ss`, the format Duo uses for
/// `health_check_start_timestamp` / `health_check_end_timestamp`.
#[cfg(target_os = "windows")]
fn utc_timestamp_string() -> String {
    #[repr(C)]
    struct SYSTEMTIME {
        wYear: u16,
        wMonth: u16,
        wDayOfWeek: u16,
        wDay: u16,
        wHour: u16,
        wMinute: u16,
        wSecond: u16,
        wMilliseconds: u16,
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetSystemTime(lpSystemTime: *mut SYSTEMTIME);
    }
    let mut st = SYSTEMTIME {
        wYear: 0,
        wMonth: 0,
        wDayOfWeek: 0,
        wDay: 0,
        wHour: 0,
        wMinute: 0,
        wSecond: 0,
        wMilliseconds: 0,
    };
    unsafe { GetSystemTime(&mut st) };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
    )
}

#[cfg(not(target_os = "windows"))]
fn utc_timestamp_string() -> String {
    String::new()
}

/// Rewrites the freshness fields of a payload: `health_check_*_timestamp` and
/// the matching `posture_check_*_epoch` values move to now (start) and now+1s
/// (end). Everything else stays byte-identical to the accepted payload.
fn refresh_payload_freshness(payload_str: &str) -> Result<String> {
    let mut payload: Value =
        serde_json::from_str(payload_str).context("payload is not valid JSON")?;
    let obj = payload
        .as_object_mut()
        .ok_or_else(|| anyhow!("payload must be a JSON object"))?;
    let start = utc_timestamp_string();
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("system clock before UNIX epoch")?
        .as_secs();
    if obj.contains_key("health_check_start_timestamp") {
        obj.insert("health_check_start_timestamp".into(), Value::String(start.clone()));
    }
    if obj.contains_key("health_check_end_timestamp") {
        obj.insert("health_check_end_timestamp".into(), Value::String(start));
    }
    if obj.contains_key("posture_check_start_epoch") {
        obj.insert(
            "posture_check_start_epoch".into(),
            Value::Number(epoch.into()),
        );
    }
    if obj.contains_key("posture_check_end_epoch") {
        obj.insert(
            "posture_check_end_epoch".into(),
            Value::Number((epoch + 1).into()),
        );
    }
    serde_json::to_string(&payload).context("failed to serialize refreshed payload")
}

/// Loads the frozen/harvested payload and, when a target identity is given,
/// rewrites `reporting_identifiers` so the server resolves the POST to that
/// device (the signing key is verified against the key registered for the
/// `ztna_device_id` in the payload — a mismatched pair yields the misleading
/// `INVALID_BASE64_PAYLOAD` error).
fn retargeted_payload(
    payload_path: &Path,
    device_id: Option<&str>,
    duo_device_id: Option<&str>,
    org_id: &str,
) -> Result<String> {
    let payload_bytes =
        fs::read(payload_path)
            .with_context(|| format!("failed to read frozen payload {}", payload_path.display()))?;
    let payload_str = String::from_utf8(payload_bytes)
        .context("frozen payload is not valid UTF-8")?
        .trim()
        .to_string();
    let Some(ztna_id) = device_id else {
        return Ok(payload_str);
    };
    let mut payload: Value =
        serde_json::from_str(&payload_str).context("frozen payload is not valid JSON")?;
    let obj = payload
        .as_object_mut()
        .ok_or_else(|| anyhow!("frozen payload must be a JSON object"))?;
    // Freshness: the device-online verdict only stays alive while payloads
    // with NEW health_check timestamps keep arriving (doc §4). Without Duo
    // Desktop running there is no memory harvest, so regenerate them here.
    let now = local_timestamp_string();
    for key in [
        "health_check_start_timestamp",
        "health_check_end_timestamp",
    ] {
        if obj.contains_key(key) {
            obj.insert(key.into(), Value::String(now.clone()));
        }
    }
    let ri = obj
        .entry("reporting_identifiers")
        .or_insert_with(|| Value::Object(Default::default()));
    let m = ri
        .as_object_mut()
        .ok_or_else(|| anyhow!("reporting_identifiers must be an object"))?;
    m.insert(
        "ztna_device_id".into(),
        Value::String(ztna_id.to_string()),
    );
    if let Some(dd) = duo_device_id {
        m.insert("duo_device_id".into(), Value::String(dd.to_string()));
    }
    if !org_id.is_empty() {
        m.insert("org_id".into(), Value::Number(org_id.parse().map_err(|_| {
            anyhow!("org id {org_id} is not numeric")
        })?));
    }
    serde_json::to_string(&payload).context("failed to serialize retargeted payload")
}

/// One report cycle: payload string → fresh txid → re-serialize → sign → POST.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn post_once(
    client: &reqwest::Client,
    url: &str,
    signer: Option<&Path>,
    privkey: &Path,
    pubkey: &Path,
    payload_str: &str,
    sign_mode: &str,
) -> Result<(&'static str,)> {
    // `preserve_order` keeps the original key order, so the re-serialized
    // payload stays byte-identical to the accepted one except for txid.
    let mut payload: Value = serde_json::from_str(payload_str)
        .context("frozen payload is not valid JSON")?;
    let obj = payload
        .as_object_mut()
        .ok_or_else(|| anyhow!("frozen payload must be a JSON object"))?;
    // Fresh report txid, unless the caller pins the enrollment txid
    // (OPEN_CISCO_ZTA_KEEP_TXID) so the attestation is linked to the
    // DHA enrollment's duo_enrollment_token server-side.
    if std::env::var("OPEN_CISCO_ZTA_KEEP_TXID").is_err() {
        obj.insert("txid".into(), Value::String(uuid::Uuid::new_v4().to_string()));
    }

    // Compact form, no ASCII escaping — matches the bytes Duo puts on the wire.
    let payload_json = serde_json::to_string(&payload)
        .context("failed to serialize payload")?;
    let payload_b64 = base64::engine::general_purpose::STANDARD.encode(payload_json.as_bytes());

    let (signature, via) = sign_payload(signer, privkey, pubkey, &payload_b64, sign_mode)?;

    // Optional registration_signature (OPEN_CISCO_ZTA_REG_SIG=<pem path>):
    // ECDSA over SHA256(SHA256(decoded payload)), ASN.1 DER, base64 — same
    // construction as registration/complete. Needed so the server can link
    // the attestation report to the DHA enrollment (the enroll key is only
    // known from the registration payload).
    let reg_sig: Value = match std::env::var("OPEN_CISCO_ZTA_REG_SIG") {
        Ok(pem_path) => {
            use sha2::{Digest, Sha256};
            let pem = std::fs::read_to_string(&pem_path)
                .with_context(|| format!("read {pem_path}"))?;
            let signer = crate::crypto::dpop::DpopSigner::from_pem(&pem)
                .context("REG_SIG pem unusable")?;
            let payload_bytes = base64::engine::general_purpose::STANDARD
                .decode(payload_b64.as_bytes())
                .context("decode payload for reg sig")?;
            let digest = Sha256::digest(Sha256::digest(&payload_bytes));
            use p256::ecdsa::signature::hazmat::PrehashSigner as _;
            let sig: p256::ecdsa::Signature = signer
                .signing_key()
                .sign_prehash(&digest)
                .context("reg sig failed")?;
            serde_json::json!(base64::engine::general_purpose::STANDARD.encode(sig.to_der()))
        }
        Err(_) => Value::Null,
    };

    let envelope = json!({
        "secure_payload": {
            "base64_payload_data": payload_b64,
            "signatures": {
                "device_signature": signature,
                "registration_signature": reg_sig,
            }
        }
    });

    let resp = client
        .post(url)
        .json(&envelope)
        .send()
        .await
        .context("POST to SSE posture endpoint failed")?;
    let status = resp.status();
    if status.as_u16() == 200 {
        let body = resp.text().await.unwrap_or_default();
        if !body.is_empty() {
            tracing::info!("posture update response body: {}", body);
            println!("  update body: {}", &body.chars().take(600).collect::<String>());
        }
        return Ok((via,));
    }
    let body = resp.text().await.unwrap_or_default();
    bail!("HTTP {status}: {} (baseline may have been stolen; refresh the frozen payload)", body);
}

/// Attributed variant of [`post_once`]: answers a harvested
/// `DHA.SSE.Trigger` with the exact schema Duo Desktop sends
/// (decompiled `ReportSseSecurePayload` → `HealthCheckData`): the health
/// payload enriched with the trigger's `txid` and `reporting_identifiers`,
/// signed by the device computer key (`device_signature`,
/// `registration_signature` = null — the trigger flow passes no enroll key).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn post_attributed(
    client: &reqwest::Client,
    trig: &crate::dataplane::duo_memory::SseTrigger,
    payload_str: &str,
    signer: Option<&Path>,
    privkey: &Path,
    pubkey: &Path,
    sign_mode: &str,
) -> Result<&'static str> {
    let mut payload: Value =
        serde_json::from_str(payload_str).context("payload is not valid JSON")?;
    let obj = payload
        .as_object_mut()
        .ok_or_else(|| anyhow!("payload must be a JSON object"))?;
    obj.insert("txid".into(), Value::String(trig.txid.clone()));
    let org_id: Value = trig.org_id.parse::<i64>().map(Value::from).unwrap_or_else(|_| Value::String(trig.org_id.clone()));
    let user_id: Value = trig
        .user_id
        .parse::<i64>()
        .map(Value::from)
        .unwrap_or_else(|_| Value::String(trig.user_id.clone()));
    obj.insert(
        "reporting_identifiers".into(),
        json!({
            "org_id": org_id,
            "user_id": user_id,
            "duo_device_id": trig.duo_device_id,
            "ztna_device_id": trig.ztna_device_id,
        }),
    );
    let payload_json = serde_json::to_string(&payload)?;
    let payload_b64 = base64::engine::general_purpose::STANDARD.encode(payload_json.as_bytes());
    let (signature, via) = sign_payload(signer, privkey, pubkey, &payload_b64, sign_mode)?;
    let envelope = json!({
        "secure_payload": {
            "base64_payload_data": payload_b64,
            "signatures": {
                "device_signature": signature,
                "registration_signature": Value::Null,
            }
        }
    });
    let resp = client
        .post(&trig.url)
        .json(&envelope)
        .send()
        .await
        .context("POST attributed SSE report failed")?;
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    if status.as_u16() == 200 && body.contains("OK") {
        return Ok(via);
    }
    bail!("HTTP {status}: {}", body.chars().take(300).collect::<String>());
}

/// Synthesize an attributed SSE report entirely from the payload's own
/// `reporting_identifiers` + a locally generated `txid` — no Duo-memory
/// `DHA.SSE.Trigger` required. The server accepts a self-made txid (verified
/// via protocol probes), so this keeps the compliance-attribution
/// signal flowing even after the official agent / Duo Desktop stop delivering
/// fresh triggers. `reporting_identifiers` is preserved byte-for-byte from the
/// harvested payload; only `txid` is replaced with a fresh UUID.
#[cfg(target_os = "windows")]
pub(crate) async fn post_synthetic_attributed(
    client: &reqwest::Client,
    url: &str,
    signer: Option<&Path>,
    privkey: &Path,
    pubkey: &Path,
    payload_str: &str,
    sign_mode: &str,
) -> Result<&'static str> {
    let mut payload: Value =
        serde_json::from_str(payload_str).context("payload is not valid JSON")?;
    let obj = payload
        .as_object_mut()
        .ok_or_else(|| anyhow!("payload must be a JSON object"))?;
    // Require the harvested attribution fields; if absent (frozen baseline),
    // fall back to the plain report instead of sending a non-counted one.
    let identifiers = obj
        .get("reporting_identifiers")
        .cloned()
        .ok_or_else(|| anyhow!("payload has no reporting_identifiers"))?;
    let ri = identifiers
        .as_object()
        .ok_or_else(|| anyhow!("reporting_identifiers is not an object"))?;
    let has_ids = ["org_id", "user_id", "duo_device_id", "ztna_device_id"]
        .iter()
        .all(|k| ri.contains_key(*k));
    if !has_ids {
        bail!("reporting_identifiers incomplete");
    }
    obj.insert("txid".into(), Value::String(uuid::Uuid::new_v4().to_string()));
    let payload_json = serde_json::to_string(&payload)?;
    let payload_b64 = base64::engine::general_purpose::STANDARD.encode(payload_json.as_bytes());
    let (signature, via) = sign_payload(signer, privkey, pubkey, &payload_b64, sign_mode)?;
    let envelope = json!({
        "secure_payload": {
            "base64_payload_data": payload_b64,
            "signatures": {
                "device_signature": signature,
                "registration_signature": Value::Null,
            }
        }
    });
    let resp = client
        .post(url)
        .json(&envelope)
        .send()
        .await
        .context("POST synthetic attributed SSE report failed")?;
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    if status.as_u16() == 200 && body.contains("OK") {
        return Ok(via);
    }
    bail!("HTTP {status}: {}", body.chars().take(300).collect::<String>());
}

#[cfg(target_os = "windows")]
fn sign_payload(
    signer: Option<&Path>,
    privkey: &Path,
    pubkey: &Path,
    payload_b64: &str,
    mode: &str,
) -> Result<(String, &'static str)> {
    let priv_blob = fs::read(privkey).with_context(|| format!("read {}", privkey.display()))?;
    let pub_blob = fs::read(pubkey).with_context(|| format!("read {}", pubkey.display()))?;

    let mut tpm_error = None;
    if mode == "tpm" || mode == "auto" {
        // The TPM signs SHA256(SHA256(DECODED payload bytes)) — exactly what
        // duosign.exe does (Convert.FromBase64String first). Signing the raw
        // base64 text produces a different digest and the server rejects it.
        let payload_bytes: Vec<u8> = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            payload_b64.as_bytes(),
        )
        .with_context(|| "decode base64 payload for TPM signing")?;
        match crate::crypto::tpm_sign::tpm_sign(&priv_blob, &pub_blob, &payload_bytes) {
            Ok(der) => {
                let sig =
                    base64::engine::general_purpose::STANDARD.encode(&der);
                return Ok((sig, "tpm"));
            }
            Err(e) => {
                let detail = format!("{e:#}");
                tpm_error = Some(anyhow!(detail));
                if mode == "tpm" {
                    return Err(e.context("TPM signing failed"));
                }
            }
        }
    }

    // External duosign.exe fallback (subprocess mode, or auto after TPM failure).
    let signer = signer.ok_or_else(|| {
        let msg = format!("TPM signing unavailable and no external signer configured");
        match &tpm_error {
            Some(e) => anyhow!("{msg}: {e:#}"),
            None => anyhow!(msg),
        }
    })?;
    let out = std::process::Command::new(signer)
        .arg(privkey)
        .arg(pubkey)
        .arg(payload_b64)
        .output()
        .with_context(|| format!("failed to run signer {}", signer.display()))?;
    if !out.status.success() {
        bail!(
            "signer exited with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let sig = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if sig.is_empty() {
        bail!("signer produced an empty signature");
    }
    Ok((sig, "subprocess"))
}

/// Resolves the report endpoint: explicit URL env → org id env → org id
/// extracted from the Duo key filename → enrollment org id.
fn resolve_url(_base_dir: &Path, enrollment_org_id: &str) -> Option<String> {
    let env_url = std::env::var(ENV_URL).ok();
    let env_org = std::env::var(ENV_ORG_ID).ok();
    resolve_url_with(&env_url, &env_org, enrollment_org_id)
}

/// Pure form of [`resolve_url`] so tests don't touch process env.
fn resolve_url_with(
    env_url: &Option<String>,
    env_org: &Option<String>,
    enrollment_org_id: &str,
) -> Option<String> {
    if let Some(url) = env_url
        .as_deref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        return Some(url);
    }
    let org_id = env_org
        .as_deref()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(extract_org_from_duo_keys)
        .unwrap_or_else(|| enrollment_org_id.to_string());
    if org_id.trim().is_empty() {
        return None;
    }
    Some(format!(
        "https://{DEFAULT_SSE_HOST}/v1/dha/{org}/update",
        org = org_id.trim()
    ))
}

#[cfg(target_os = "windows")]
fn extract_org_from_duo_keys() -> Option<String> {
    // Key files are named `privatekey-zo-<ztnaId>-<orgId>`; the org id is the
    // trailing dash-separated segment.
    let privkey = resolve_keys().ok()?.0;
    let name = privkey.file_name()?.to_str()?;
    name.rsplit('-').next().map(|s| s.to_string())
}

#[cfg(not(target_os = "windows"))]
fn extract_org_from_duo_keys() -> Option<String> {
    None
}

#[cfg(target_os = "windows")]
fn resolve_signer(base_dir: &Path) -> Option<PathBuf> {
    if let Ok(p) = std::env::var(ENV_SIGNER) {
        let p = PathBuf::from(p.trim());
        if p.is_file() {
            return Some(p);
        }
    }
    let candidate = base_dir.join("duosign.exe");
    if candidate.is_file() {
        return Some(candidate);
    }
    // ProgramData fallback so a system-wide deployment needs no env vars.
    let candidate = PathBuf::from(r"C:\ProgramData\open-cisco-zta\duosign.exe");
    if candidate.is_file() {
        return Some(candidate);
    }
    None
}

#[cfg(target_os = "windows")]
fn resolve_keys() -> Result<(PathBuf, PathBuf)> {
    if let (Ok(p), Ok(u)) = (
        std::env::var(ENV_PRIVKEY),
        std::env::var(ENV_PUBKEY),
    ) {
        return Ok((PathBuf::from(p), PathBuf::from(u)));
    }
    // Our own key store wins: once the installer has copied the blobs here,
    // the client stays functional even if Duo Desktop (and its key directory)
    // is removed. Duo's directory remains a bootstrap fallback only.
    let find_in = |dir: &Path, prefix: &str| -> Result<Option<PathBuf>> {
        if !dir.is_dir() {
            return Ok(None);
        }
        let mut found = Vec::new();
        for entry in fs::read_dir(dir).with_context(|| format!("cannot list {}", dir.display()))? {
            let entry = entry?;
            if let Some(name) = entry.file_name().to_str() {
                if name.starts_with(prefix) {
                    found.push(entry.path());
                }
            }
        }
        match found.len() {
            0 => Ok(None),
            1 => Ok(Some(found.remove(0))),
            _ => bail!("multiple {prefix}* keys in {} — set {ENV_PRIVKEY}/{ENV_PUBKEY}", dir.display()),
        }
    };
    let find = |prefix: &str| -> Result<PathBuf> {
        let own = Path::new(OWN_KEYS_DIR);
        if let Some(p) = find_in(own, prefix)? {
            return Ok(p);
        }
        let duo = Path::new(DUO_KEYS_DIR);
        if let Some(p) = find_in(duo, prefix)? {
            return Ok(p);
        }
        bail!(
            "no {prefix}* key found in {} or {} — set {ENV_PRIVKEY}/{ENV_PUBKEY}",
            own.display(),
            duo.display()
        )
    };
    let privkey = find("privatekey-")?;
    let pubkey = find("publickey-")?;
    Ok((privkey, pubkey))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_resolve_url_env_org() {
        let url = resolve_url_with(&None, &Some("12345".into()), "999");
        assert_eq!(url.as_deref(), Some("https://sseposture-routing-commercial.k8s.5c10.org/v1/dha/12345/update"));
    }

    #[test]
    fn test_resolve_url_fallback_to_enrollment() {
        let url = resolve_url_with(&None, &None, "12345");
        assert_eq!(url.as_deref(), Some("https://sseposture-routing-commercial.k8s.5c10.org/v1/dha/12345/update"));
    }

    #[test]
    fn test_resolve_url_explicit_env_wins() {
        let url = resolve_url_with(
            &Some("https://example.invalid/v1/dha/1/update".into()),
            &Some("12345".into()),
            "999",
        );
        assert_eq!(url.as_deref(), Some("https://example.invalid/v1/dha/1/update"));
    }

    #[test]
    fn test_payload_reserialization_keeps_order_and_txid() {
        let raw = r#"{"a_nested":{"z_key":1,"a_key":null},"txid":"old","n":123}"#;
        let mut v: Value = serde_json::from_str(raw).unwrap();
        v.as_object_mut()
            .unwrap()
            .insert("txid".into(), Value::String("new".into()));
        let out = serde_json::to_string(&v).unwrap();
        assert_eq!(out, r#"{"a_nested":{"z_key":1,"a_key":null},"txid":"new","n":123}"#);
    }

    /// Critical invariant: re-serializing the captured Duo payload with a new
    /// txid must produce bytes identical to the original except for the txid
    /// field. Skipped when the captured payload is not present on this machine.
    #[test]
    fn test_real_payload_byte_fidelity() {
        let Ok(dir) = std::env::var("USERPROFILE") else { return };
        let path = std::path::Path::new(&dir)
            .join("AppData")
            .join("Roaming")
            .join("open-cisco-zta")
            .join("posture_payload.json");
        let Ok(raw) = fs::read_to_string(&path) else {
            eprintln!("skipping: {} not present", path.display());
            return;
        };
        let raw = raw.trim().to_string();
        let (original, original_txid) = if raw.starts_with('{') {
            let v: Value = serde_json::from_str(&raw).unwrap();
            let txid = v["txid"].as_str().unwrap().to_string();
            (raw, txid)
        } else {
            use base64::Engine as _;
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(raw.as_bytes())
                .unwrap();
            let text = String::from_utf8(decoded).unwrap();
            let v: Value = serde_json::from_str(&text).unwrap();
            let txid = v["txid"].as_str().unwrap().to_string();
            (text, txid)
        };

        let mut v: Value = serde_json::from_str(&original).unwrap();
        v.as_object_mut().unwrap().insert(
            "txid".into(),
            Value::String("00000000-0000-0000-0000-000000000000".into()),
        );
        let re = serde_json::to_string(&v).unwrap();

        // Re-serialized with the ORIGINAL txid must be byte-identical.
        let mut v2: Value = serde_json::from_str(&original).unwrap();
        v2.as_object_mut()
            .unwrap()
            .insert("txid".into(), Value::String(original_txid.clone()));
        assert_eq!(
            serde_json::to_string(&v2).unwrap(),
            original,
            "re-serialization must be byte-identical to the original"
        );

        // Replacing txid changes exactly the txid value: same length prefix/suffix.
        let without_txid_a = original.replacen(&original_txid, "X", 1);
        let without_txid_b = re.replacen("00000000-0000-0000-0000-000000000000", "X", 1);
        assert_eq!(
            without_txid_a, without_txid_b,
            "payloads must differ only in the txid value"
        );
    }
}
