//! Cisco ZTNA proxy SSO re-authentication.
//!
//! A `407 Proxy Authentication Required` CONNECT response carries a
//! `proxy-authenticate` challenge describing an SSO realm and an `authorizeurl`.
//! After the browser flow completes, the `AUTHCODE_SSO_JWT` cookie value is
//! replayed as `Proxy-Authorization: Bearer <token>` on the next CONNECT.

use anyhow::{bail, Context, Result};
use http::{HeaderMap, HeaderValue};
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

static TOKEN: RwLock<Option<String>> = RwLock::new(None);
static BASE_DIR: OnceLock<PathBuf> = OnceLock::new();

pub const TOKEN_FILE: &str = "proxy_auth_token";
pub const REAUTH_URL_FILE: &str = "proxy_reauth_url.txt";

fn token_path() -> Option<PathBuf> {
    BASE_DIR.get().map(|d| d.join(TOKEN_FILE))
}

pub fn init(base_dir: &Path) {
    let _ = BASE_DIR.set(base_dir.to_path_buf());
    reload_from_disk();
    if current().is_some() {
        tracing::info!("proxy SSO token loaded from {}", base_dir.join(TOKEN_FILE).display());
    }
}

pub fn current() -> Option<String> {
    TOKEN.read().ok().and_then(|g| g.clone())
}

/// Re-read the token file so a freshly pasted token is picked up without a restart.
pub fn reload_from_disk() {
    let Some(path) = token_path() else { return };
    let Ok(text) = std::fs::read_to_string(&path) else { return };
    let tok = text.trim().trim_matches('"').trim().to_string();
    if tok.is_empty() || tok.split('.').count() != 3 {
        return;
    }
    let changed = current().as_deref() != Some(tok.as_str());
    if changed {
        tracing::info!("proxy SSO token refreshed ({} chars)", tok.len());
        if let Ok(mut w) = TOKEN.write() {
            *w = Some(tok);
        }
    }
}

pub fn apply(headers: &mut HeaderMap) {
    reload_from_disk();
    if let Some(tok) = current() {
        if let Ok(v) = HeaderValue::from_str(&format!("Bearer {}", tok)) {
            headers.insert(http::header::PROXY_AUTHORIZATION, v);
        }
    }
}

fn challenge_field<'a>(challenge: &'a str, key: &str) -> Option<&'a str> {
    challenge.split(',').find_map(|part| {
        let p = part.trim();
        p.strip_prefix(key).map(|v| v.trim().trim_matches('"'))
    })
}

/// Turn the 407 challenge into a browser URL the user can open to log in.
pub fn reauth_url_from_challenge(challenge: &str) -> Option<String> {
    let raw = challenge_field(challenge, "authorizeurl=")?;
    let raw = raw.trim();
    let base = if raw.starts_with("http") {
        raw.to_string()
    } else {
        format!("https://{}", raw)
    };
    let sep = if base.contains('?') { '&' } else { '?' };
    let state = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let callback = challenge_field(challenge, "callbackurl=")
        .map(|c| {
            if c.starts_with("http") {
                c.to_string()
            } else {
                format!("https://{}", c)
            }
        })
        .unwrap_or_else(|| "https://login.ztna.sse.cisco.com/callback".to_string());
    Some(format!(
        "{base}{sep}response_type=code&client_id=ztna&redirect_uri={}&state={state:x}",
        urlencode(&callback)
    ))
}

fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// Decode the middle segment of a compact JWS/JWT as JSON, if possible.
pub fn decode_jwt_payload(token: &str) -> Option<serde_json::Value> {
    let seg = token.split('.').nth(1)?;
    let bytes = base64url_decode(seg)?;
    serde_json::from_slice(&bytes).ok()
}

fn base64url_decode(seg: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(seg.trim())
        .ok()
        .or_else(|| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(format!("{}{}", seg, "=".repeat((4 - seg.len() % 4) % 4)))
                .ok()
        })
}

/// Exchange an SSO `authorization_code` for a session access token at the
/// Cisco `tokenurl` endpoint. The endpoint requires **client-cert (mTLS)
/// authentication** with the ZTNA device identity — plain TLS is rejected
/// with `certificate_required` — so the request is made via the rustls+CNG
/// stack (TPM-backed key, same as the data plane).
pub async fn exchange_auth_code(
    code: &str,
    tokenurl_host: &str,
    tokenurl_path: &str,
    redirect_uri: &str,
    enrollment_id: &str,
) -> Result<String> {
    use std::time::Duration;

    const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(30);

    let body = format!(
        "grant_type=authorization_code&code={}&client_id=ztna&redirect_uri={}",
        urlencode(code),
        urlencode(redirect_uri)
    );
    // TEMP DEBUG HOOKS (removed once the working combination is found):
    //   ZTA_TOKEX_MODE=h1|h2       transport (default h1)
    //   ZTA_TOKEX_BODY=form|json   request body encoding (default form)
    //   ZTA_TOKEX_UA=<value>       User-Agent header (default none)
    let mode = std::env::var("ZTA_TOKEX_MODE").unwrap_or_else(|_| "h1".into());
    let body_kind = std::env::var("ZTA_TOKEX_BODY").unwrap_or_else(|_| "form".into());
    let ua = std::env::var("ZTA_TOKEX_UA").ok();

    let body_str = if body_kind == "json" {
        serde_json::json!({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
        })
        .to_string()
    } else {
        body
    };
    let content_type = if body_kind == "json" {
        "application/json"
    } else {
        "application/x-www-form-urlencoded"
    };

    let request_id = uuid::Uuid::new_v4().to_string();
    let enrollment = enrollment_id.to_string();
    let path = tokenurl_path.to_string();

    let host = tokenurl_host.to_string();
    let response_bytes = tokio::time::timeout(EXCHANGE_TIMEOUT, async move {
        let tcp = tokio::net::TcpStream::connect((host.as_str(), 443))
            .await
            .with_context(|| format!("Failed to connect to {host}:443 for SSO token exchange"))?;
        let _ = tcp.set_nodelay(true);
        #[cfg(target_os = "windows")]
        {
            if mode == "h2" {
                let tls = crate::crypto::rustls_cng::connect(&host, tcp, b"h2").await?;
                let (mut client, conn) = h2::client::handshake(tls)
                    .await
                    .context("h2 handshake failed for token exchange")?;
                tokio::spawn(async move {
                    let _ = conn.await;
                });
                let mut builder = http::Request::builder()
                    .method(http::Method::POST)
                    .uri(format!("https://{host}{path}"))
                    .header("content-type", content_type)
                    .header("x-request-id", request_id.as_str())
                    .header("x-zta-enrollment-id", enrollment.as_str());
                if let Some(u) = &ua {
                    builder = builder.header("user-agent", u.as_str());
                }
                let req = builder.body(()).context("bad h2 request")?;
                let (resp_fut, mut send) = client
                    .send_request(req, false)
                    .context("failed to send h2 token request")?;
                send.send_data(body_str.into(), true)
                    .context("failed to send h2 token body")?;
                let resp = resp_fut
                    .await
                    .context("no h2 response for token exchange")?;
                let status_line = format!("HTTP/2 {}", resp.status());
                let mut body_bytes = Vec::new();
                let mut rb = resp.into_body();
                while let Some(chunk) = rb.data().await {
                    let c = chunk.context("h2 body error")?;
                    body_bytes.extend_from_slice(&c);
                    let _ = rb.flow_control().release_capacity(c.len());
                }
                let mut full = status_line.into_bytes();
                full.extend_from_slice(b"\r\n\r\n");
                full.extend_from_slice(&body_bytes);
                Ok::<Vec<u8>, anyhow::Error>(full)
            } else {
                let mut header_block = format!(
                    "POST {} HTTP/1.1\r\n\
                     Host: {}\r\n\
                     Content-Type: {}\r\n\
                     Content-Length: {}\r\n\
                     Accept: application/json\r\n\
                     x-request-id: {}\r\n\
                     x-zta-enrollment-id: {}\r\n",
                    path,
                    host,
                    content_type,
                    body_str.len(),
                    request_id,
                    enrollment
                );
                if let Some(u) = &ua {
                    header_block.push_str(&format!("User-Agent: {}\r\n", u));
                }
                header_block.push_str("Connection: close\r\n\r\n");
                let mut tls = crate::crypto::rustls_cng::connect(&host, tcp, b"http/1.1").await?;
                tls.write_all(header_block.as_bytes()).await?;
                tls.write_all(body_str.as_bytes()).await?;
                tls.flush().await?;
                let mut buf = Vec::new();
                tls.read_to_end(&mut buf).await?;
                Ok::<Vec<u8>, anyhow::Error>(buf)
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (&mode, &ua, &content_type, &body_str, &path, &request_id, &enrollment);
            anyhow::bail!("SSO token exchange requires the Windows CNG identity path")
        }
    })
    .await
    .context("Timed out during SSO token exchange")??;

    let parsed = parse_http1(&response_bytes)?;
    tracing::info!(
        "SSO token exchange response: status={}, content_type={}, {} bytes",
        parsed.status,
        parsed.content_type.as_deref().unwrap_or("<none>"),
        response_bytes.len()
    );
    if parsed.status != 200 {
        bail!(
            "SSO token exchange failed with HTTP {} ({} bytes, content-type {})",
            parsed.status,
            response_bytes.len(),
            parsed.content_type.as_deref().unwrap_or("<none>")
        );
    }
    let json: serde_json::Value =
        serde_json::from_str(parsed.body.trim()).context("Invalid JSON from token endpoint")?;
    // Field names only (never values): records whether the token endpoint also
    // returns a refresh token, which would allow silent renewal on 407.
    if let Some(obj) = json.as_object() {
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        tracing::info!("token response fields: {}", keys.join(","));
    }
    let access = json
        .get("access_token")
        .and_then(|v| v.as_str())
        .context("Token endpoint response missing access_token")?
        .to_string();
    Ok(access)
}

struct RawHttp1 {
    status: u16,
    content_type: Option<String>,
    body: String,
}

fn parse_http1(raw: &[u8]) -> Result<RawHttp1> {
    let sep = b"\r\n\r\n";
    let header_end = raw
        .windows(sep.len())
        .position(|w| w == sep)
        .unwrap_or(raw.len());
    let header_part = String::from_utf8_lossy(&raw[..header_end]);
    let raw_body = if header_end + sep.len() <= raw.len() {
        &raw[header_end + sep.len()..]
    } else {
        &[][..]
    };
    let status: u16 = header_part
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let mut chunked = false;
    let mut content_type = None;
    for line in header_part.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_lowercase().contains("chunked")
            {
                chunked = true;
            } else if k.trim().eq_ignore_ascii_case("content-type") {
                content_type = Some(v.trim().to_string());
            }
        }
    }

    let body = if chunked {
        decode_chunked(raw_body)
    } else {
        raw_body.to_vec()
    };
    Ok(RawHttp1 {
        status,
        content_type,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

fn decode_chunked(mut input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while !input.is_empty() {
        let line_end = match input.windows(2).position(|w| w == b"\r\n") {
            Some(pos) => pos,
            None => break,
        };
        let size = match std::str::from_utf8(&input[..line_end]) {
            Ok(s) => s
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .parse::<usize>()
                .unwrap_or(0),
            Err(_) => 0,
        };
        input = &input[line_end + 2..];
        if size == 0 || input.len() < size {
            break;
        }
        out.extend_from_slice(&input[..size]);
        input = &input[std::cmp::min(size + 2, input.len())..];
    }
    out
}

/// Log the SSO hint and persist the URL for the `auth` subcommand.
pub fn handle_challenge(headers: &HeaderMap) {
    let mut challenge = String::new();
    for v in headers.get_all(http::header::PROXY_AUTHENTICATE) {
        if let Ok(s) = v.to_str() {
            challenge.push_str(s);
        }
    }
    // Persist the raw challenge too: it carries `tokenurl` and `callbackurl`
    // needed for the authorization_code exchange.
    if let Some(dir) = BASE_DIR.get() {
        let _ = std::fs::write(dir.join(CHALLENGE_FILE), &challenge);
    }
    let Some(url) = reauth_url_from_challenge(&challenge) else { return };
    if let Some(dir) = BASE_DIR.get() {
        let _ = std::fs::write(dir.join(REAUTH_URL_FILE), &url);
    }
    tracing::warn!("proxy requires SSO re-authentication (407).");
    tracing::warn!("  1) open : {url}");
    tracing::warn!("  2) log in until the browser lands on login.ztna.sse.cisco.com/callback");
    tracing::warn!("  3) copy cookie AUTHCODE_SSO_JWT, then run: open-cisco-zta auth");
    if current().is_some() {
        tracing::warn!("  current token was rejected or expired");
    }
}

pub const CHALLENGE_FILE: &str = "proxy_auth_challenge.txt";

/// The raw `proxy-authenticate` challenge saved from the latest 407 response.
pub fn stored_challenge() -> Option<String> {
    let dir = BASE_DIR.get()?;
    std::fs::read_to_string(dir.join(CHALLENGE_FILE))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// `(tokenurl_host, tokenurl_path, callback_url)` parsed from the stored
/// challenge, with sane defaults matching the current Cisco SSE endpoints.
pub fn stored_token_endpoint() -> (String, String, String) {
    let challenge = stored_challenge().unwrap_or_default();
    let tokenurl = challenge_field(&challenge, "tokenurl=").unwrap_or("client.ztna.sse.cisco.com/oauth2/v1/token");
    let (host, path) = match tokenurl.split_once('/') {
        Some((h, p)) => (h.to_string(), format!("/{p}")),
        None => (tokenurl.to_string(), "/oauth2/v1/token".to_string()),
    };
    let callback = challenge_field(&challenge, "callbackurl=")
        .map(|c| {
            if c.starts_with("http") {
                c.to_string()
            } else {
                format!("https://{c}")
            }
        })
        .unwrap_or_else(|| "https://login.ztna.sse.cisco.com/callback".to_string());
    (host, path, callback)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_http1_extracts_status_and_content_type() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        let parsed = parse_http1(raw).expect("parse");
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.content_type.as_deref(), Some("application/json"));
        assert_eq!(parsed.body, "{}");
    }
}
