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

/// POST `path` to `host:443` over mTLS using the configured PEM identity.
/// Shared by the authorization-code exchange and the diagnostic probe so both
/// use the same TLS configuration as the data plane.
async fn write_http1<S>(
    mut tls: S,
    host: &str,
    path: &str,
    content_type: &str,
    body: &str,
    request_id: &str,
    enrollment_id: &str,
) -> Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let header_block = format!(
        "POST {} HTTP/1.1\r\n\
         Host: {}\r\n\
         Content-Type: {}\r\n\
         Content-Length: {}\r\n\
         Accept: application/json\r\n\
         x-request-id: {}\r\n\
         x-zta-enrollment-id: {}\r\n\
         Connection: close\r\n\r\n",
        path, host, content_type, body.len(), request_id, enrollment_id
    );
    tls.write_all(header_block.as_bytes()).await?;
    tls.write_all(body.as_bytes()).await?;
    tls.flush().await?;
    let mut buf = Vec::new();
    tls.read_to_end(&mut buf).await?;
    Ok(buf)
}

async fn mtls_post(
    host: &str,
    path: &str,
    content_type: &str,
    body: &str,
    request_id: &str,
    enrollment_id: &str,
) -> Result<Vec<u8>> {
    let dir = BASE_DIR.get().context("proxy_auth::init was not called")?;
    let mgr = crate::config::ConfigManager::with_dir(dir);

    #[cfg(target_os = "windows")]
    if mgr
        .load_enrollment()
        .ok()
        .and_then(|e| e.cert_source)
        .as_deref()
        == Some("windows-store")
    {
        let tcp = tokio::net::TcpStream::connect((host, 443))
            .await
            .with_context(|| format!("Failed to connect to {host}:443"))?;
        let _ = tcp.set_nodelay(true);
        let tls = crate::crypto::rustls_cng::connect(host, tcp, b"http/1.1").await?;
        return write_http1(
            tls,
            host,
            path,
            content_type,
            body,
            request_id,
            enrollment_id,
        )
        .await;
    }

    let cert = mgr.cert_path();
    let key = mgr.key_path();
    let cert_opt = cert.exists().then_some(cert.as_path());
    let key_opt = key.exists().then_some(key.as_path());
    let tls_cfg = crate::crypto::TlsConfig::for_http1(cert_opt, key_opt);
    let connector = crate::crypto::create_ssl_connector(&tls_cfg)?;

    let tcp = tokio::net::TcpStream::connect((host, 443))
        .await
        .with_context(|| format!("Failed to connect to {host}:443"))?;
    let _ = tcp.set_nodelay(true);
    let ssl = connector
        .configure()?
        .into_ssl(host)
        .context("Failed to configure SSL for token exchange")?;
    let mut tls = tokio_openssl::SslStream::new(ssl, tcp)?;
    std::pin::Pin::new(&mut tls)
        .connect()
        .await
        .context("mTLS handshake failed for token exchange")?;

    write_http1(
        tls,
        host,
        path,
        content_type,
        body,
        request_id,
        enrollment_id,
    )
    .await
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

/// The `iat` claim of a proxy token, when it parses as a JWT.
fn issued_at(token: &str) -> Option<i64> {
    decode_jwt_payload(token)?.get("iat")?.as_i64()
}

/// True when `current` is a usable token that is genuinely *fresher* than the
/// one the proxy just rejected — i.e. a refresh has landed and a replay is
/// worth trying.
///
/// This used to be a plain inequality (`current != rejected`), which is wrong
/// in a way that is invisible until you read the log closely. On 2026-12-15
/// the sequence was:
///
/// ```text
/// .814  Exchange succeeded, token (615 chars)   <- a real, brand-new token
/// .846  407                                     <- the proxy rejected it
/// 7.204  "token refreshed after 407; replaying" <- but nothing had changed
/// ```
///
/// The `407` at `.846` invalidated the cache, dropping the very token the
/// exchange had just produced. `hold_until_refreshed` then polled `apply()`,
/// which re-read the *older* token off disk, saw it differ from `rejected`,
/// declared success, and replayed with a token older than the one that had
/// just failed. The proxy returned 407 again, which is the only thing it
/// could have done.
///
/// Comparing `iat` makes "different" mean "newer". A token with no readable
/// `iat` falls back to the old inequality: we would rather replay than hang,
/// and the caller still gets a bounded number of attempts.
pub(crate) fn refreshed(current: Option<&str>, rejected: Option<&str>) -> bool {
    let Some(tok) = current.filter(|t| !t.is_empty()) else {
        return false;
    };
    if Some(tok) == rejected {
        return false;
    }
    match (issued_at(tok), rejected.and_then(issued_at)) {
        (Some(new), Some(old)) => new > old,
        _ => true,
    }
}

/// Poll `read` every `interval` until it yields a token different from
/// `rejected`, or `timeout` elapses. Returns true when a fresh token appeared.
///
/// Kept generic over `read` so the loop is unit-tested without touching the
/// real token file or the global state.
pub(crate) async fn wait_for_refresh<F>(
    mut read: F,
    rejected: Option<String>,
    timeout: std::time::Duration,
    interval: std::time::Duration,
) -> bool
where
    F: FnMut() -> Option<String>,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if refreshed(read().as_deref(), rejected.as_deref()) {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(interval).await;
    }
}

/// Hold the caller until the on-disk token changes from `rejected`, re-reading
/// the token file on every poll. Used by the data plane to replay a `407`ed
/// request once the supervisor has refreshed the token, so the user sees no
/// failure. Returns true on a fresh token, false on timeout.
pub async fn hold_until_refreshed(rejected: Option<String>, timeout: std::time::Duration) -> bool {
    wait_for_refresh(
        || {
            reload_from_disk();
            current()
        },
        rejected,
        timeout,
        std::time::Duration::from_millis(500),
    )
    .await
}

fn challenge_field<'a>(challenge: &'a str, key: &str) -> Option<&'a str> {
    challenge.split(',').find_map(|part| {
        let p = part.trim();
        p.strip_prefix(key).map(|v| v.trim().trim_matches('"'))
    })
}

/// The `scope=` value from a 407 challenge, e.g. `sse-zta-sso-reauth`.
///
/// This is one half of the token-cache key. It is deliberately *not* treated
/// as optional: a challenge with no scope describes a realm we cannot cache
/// against, and silently substituting a default would let two unrelated realms
/// share an entry.
pub fn scope_from_challenge(challenge: &str) -> Option<&str> {
    challenge_field(challenge, "scope=")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
}

/// The `resource=` value from a 407 challenge, when the proxy supplies one.
///
/// Not every challenge observed on this deployment carries it, so callers must
/// tolerate `None` and fall back to the CONNECT authority they were trying to
/// reach.
pub fn resource_from_challenge(challenge: &str) -> Option<&str> {
    challenge_field(challenge, "resource=")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
}

/// Turn the 407 challenge into a browser URL the user can open to log in.
pub fn reauth_url_from_challenge(challenge: &str) -> Option<String> {    let raw = challenge_field(challenge, "authorizeurl=")?;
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
    urlencode_bytes(s.as_bytes())
}

/// Percent-encode raw bytes with no context-specific exemption.
///
/// `application/x-www-form-urlencoded` (HTML "URL-encoded form data") is not
/// RFC 3986: a space becomes `+`, and `+` *must* be escaped as `%2B`. Using
/// this for a token request body sends `}` unescaped, which some endpoints
/// (Cisco's `client.ztna.sse.cisco.com/oauth2/v1/token`) answer with an
/// immediate `400` — which the proxy then surfaces to the data plane as a
/// bare `407`, i.e. as "your SSO token expired". `reauth` itself exchanges
/// its code with the form-safe encoder below, so this path is only reachable
/// by a caller that builds the body by hand.
fn urlencode_form(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 3);
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

fn urlencode_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for &b in bytes {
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
) -> Result<TokenGrant> {
    use std::time::Duration;

    const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(30);

    let body = format!(
        "grant_type=authorization_code&code={}&client_id=ztna&redirect_uri={}",
        urlencode_form(code),
        urlencode_form(redirect_uri)
    );
    let request_id = uuid::Uuid::new_v4().to_string();
    let response_bytes = tokio::time::timeout(EXCHANGE_TIMEOUT, mtls_post(
        tokenurl_host,
        tokenurl_path,
        "application/x-www-form-urlencoded",
        &body,
        &request_id,
        enrollment_id,
    ))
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
    let grant = TokenGrant::parse(&json)?;
    Ok(grant)
}

/// A token-endpoint response, parsed with the same field discipline the official
/// client applies in `ProxyAuth::parseTokenResponse`.
///
/// We used to read `access_token` and ignore everything else. That threw away
/// two things that matter:
///
/// * `expires_in` — without it a token can only be treated as valid-until-407,
///   which is exactly the loop this codebase kept falling into.
/// * `scope` — the cache key. The official client stores tokens under
///   `(scope, resource)` and answers most 407s from that cache instead of
///   running a browser leg. Dropping the field makes that impossible.
#[derive(Debug, Clone)]
pub struct TokenGrant {
    pub access_token: String,
    pub token_type: String,
    /// Lifetime in seconds, from `expires_in`.
    pub expires_in: u64,
    pub scope: String,
}

impl TokenGrant {
    /// Parse and validate a token response body that has already been decoded
    /// from JSON. Split out from the network path so the rules are testable.
    pub fn parse(json: &serde_json::Value) -> Result<Self> {
        let access_token = json
            .get("access_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .context("token endpoint returned no access_token")?
            .to_string();

        // The official client logs the type; some tenants answer `bearer` in
        // lower case, so normalise rather than reject on case alone.
        let token_type = json
            .get("token_type")
            .and_then(|v| v.as_str())
            .unwrap_or("Bearer")
            .to_string();
        if !token_type.eq_ignore_ascii_case("bearer") {
            bail!("token endpoint returned token_type={token_type}, expected Bearer");
        }

        let expires_in = json
            .get("expires_in")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
            })
            .context("token response has no usable expires_in")?;
        if expires_in == 0 {
            // A zero-lifetime token is exactly the shape a confused server
            // returns when it re-issues a session that has already ended.
            // Refusing it here turns a silent 407 loop into one clear error.
            bail!("token response has expires_in=0 (server issued a dead token)");
        }

        // Not fatal: an absent scope means "the default scope". The official
        // client does treat an empty scope as an error, but it reads it from a
        // response that always carries one; for us a missing field is more
        // likely a tenant difference than a dead token.
        let scope = json
            .get("scope")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        if scope.is_empty() {
            tracing::warn!("token response carried no scope; callers fall back to the challenge scope");
        }

        Ok(Self {
            access_token,
            token_type,
            expires_in,
            scope,
        })
    }
}

/// Build the form body for a token request. Pure so the shape can be asserted
/// without a network round-trip.
pub(crate) fn grant_body(
    grant_type: &str,
    code: Option<&str>,
    redirect_uri: Option<&str>,
) -> String {
    let mut body = format!("grant_type={}&client_id=ztna", urlencode_form(grant_type));
    if let Some(c) = code {
        body.push_str(&format!("&code={}", urlencode_form(c)));
    }
    if let Some(r) = redirect_uri {
        body.push_str(&format!("&redirect_uri={}", urlencode_form(r)));
    }
    body
}

/// Diagnostic: POST an arbitrary `grant_type` to the token endpoint over the
/// device mTLS identity and return `(status, body)`.
///
/// **Read-only experiment, not a production path.** The production flow always
/// uses `authorization_code`, which needs a browser leg. This exists to answer
/// one question: can the endpoint mint a token from the device certificate
/// alone (`client_credentials`)? If it can, silent renewal stops depending on
/// a `407` at all. If it answers `unsupported_grant_type` / `400`, that door is
/// closed and `407` stays the only reliable trigger.
pub async fn probe_grant(
    host: &str,
    path: &str,
    enrollment_id: &str,
    grant_type: &str,
    code: Option<&str>,
    redirect_uri: Option<&str>,
) -> Result<(u16, String)> {
    use std::time::Duration;

    const PROBE_TIMEOUT: Duration = Duration::from_secs(30);

    let body_str = grant_body(grant_type, code, redirect_uri);
    let request_id = uuid::Uuid::new_v4().to_string();

    let response_bytes = tokio::time::timeout(PROBE_TIMEOUT, mtls_post(
        host,
        path,
        "application/x-www-form-urlencoded",
        &body_str,
        &request_id,
        enrollment_id,
    ))
    .await
    .context("Timed out during token grant probe")??;

    let parsed = parse_http1(&response_bytes)?;
    Ok((parsed.status, parsed.body))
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
        // Chunk sizes are hexadecimal (RFC 9112 §7.1); base 10 misreads any
        // chunk of 10+ bytes and silently truncates the body.
        let size = match std::str::from_utf8(&input[..line_end]) {
            Ok(s) => usize::from_str_radix(s.split(';').next().unwrap_or("").trim(), 16).unwrap_or(0),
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
///
/// `authority` is the CONNECT target that just drew the 407. It is the resource
/// half of the token-cache key, so it must be passed in rather than guessed:
/// the challenge only sometimes carries `resource=`, and two hosts behind the
/// same scope must not invalidate each other's entries.
///
/// `rejected` is the token the failed attempt actually carried. It is needed to
/// decide whether the shared wildcard entry is implicated; see
/// `token_cache::invalidate`.
/// Mask `upn=<user>@<org>` in a stored 407 challenge or URL.
fn redact_upn(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.to_ascii_lowercase().find("upn=") {
        out.push_str(&rest[..pos + 4]);
        let after = &rest[pos + 4..];
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '&' | '"' | '\'' | ',' | ';'))
            .unwrap_or(after.len());
        out.push_str("<redacted>");
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

pub fn handle_challenge(headers: &HeaderMap) {
    let mut challenge = String::new();
    for v in headers.get_all(http::header::PROXY_AUTHENTICATE) {
        if let Ok(s) = v.to_str() {
            challenge.push_str(s);
        }
    }
    // Persist the raw challenge (with the account name masked) because it
    // carries `tokenurl` and `callbackurl` needed for the authorization_code
    // exchange. Only the identity claim is masked: a plaintext account name on
    // disk would outlive the session it was written for.
    if let Some(dir) = BASE_DIR.get() {
        let _ = std::fs::write(dir.join(CHALLENGE_FILE), redact_upn(&challenge));
    }
    let Some(url) = reauth_url_from_challenge(&challenge) else { return };
    let url = redact_upn(&url);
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
    // Hand the browser leg to the logged-on user session; the supervisor
    // de-duplicates bursts and backs off on failure (ZTA_AUTO_REAUTH=0 opts out).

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
    fn grant_body_shapes_both_grants() {
        // client_credentials carries neither a code nor a redirect target.
        assert_eq!(
            grant_body("client_credentials", None, None),
            "grant_type=client_credentials&client_id=ztna"
        );
        // authorization_code adds the code and the original callback.
        assert_eq!(
            grant_body("authorization_code", Some("a b+c"), Some("https://x/cb")),
            "grant_type=authorization_code&client_id=ztna&code=a+b%2Bc&redirect_uri=https%3A%2F%2Fx%2Fcb"
        );
    }

    /// A token request body is `application/x-www-form-urlencoded`, not
    /// generic percent-encoding: a literal `+` in a value must become `%2B`,
    /// otherwise the endpoint decodes it back into a space. And a `}` must
    /// never survive raw. Both mistakes turn into a `400` at the token
    /// endpoint, which the proxy then reports upstream as a `407`.
    #[test]
    fn grant_body_never_leaks_form_metacharacters() {
        let body = grant_body("authorization_code", Some("ab+cd/ef=="), Some("https://h/cb"));
        assert!(body.contains("code=ab%2Bcd%2Fef%3D%3D"), "raw value leaked: {body}");
        assert!(!body.contains('+') || body.contains("code=ab%2B"), "unencoded '+' in a value: {body}");
        // A space and a plus must stay distinguishable after decoding.
        let spaced = grant_body("authorization_code", Some("a b"), Some("https://h/cb"));
        assert!(spaced.contains("code=a+b"), "space must encode as '+': {spaced}");
        let plus = grant_body("authorization_code", Some("a+b"), Some("https://h/cb"));
        assert!(plus.contains("code=a%2Bb"), "plus must encode as %2B: {plus}");
        assert_ne!(spaced, plus, "'a b' and 'a+b' must not normalize to the same body");
    }

    #[test]
    fn chunk_sizes_are_hex() {
        // 0x1a = 26 bytes: base 10 would fail the parse and drop the body.
        let body = decode_chunked(b"1a\r\n01234567890123456789012345\r\n0\r\n\r\n");
        assert_eq!(body, b"01234567890123456789012345");
        let body = decode_chunked(b"A;ext=1\r\nabcdefghij\r\n0\r\n\r\n");
        assert_eq!(body, b"abcdefghij");
    }

    #[test]
    fn parse_http1_extracts_status_and_content_type() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        let parsed = parse_http1(raw).expect("parse");
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.content_type.as_deref(), Some("application/json"));
        assert_eq!(parsed.body, "{}");
    }

    #[test]
    fn refreshed_only_on_a_new_nonempty_token() {
        assert!(refreshed(Some("new"), Some("old")));
        assert!(!refreshed(Some("old"), Some("old")));
        assert!(!refreshed(Some(""), Some("old")));
        assert!(!refreshed(None, Some("old")));
        assert!(refreshed(Some("t"), None));
    }

    /// Build an unsigned JWT-shaped string carrying only `iat`. `refreshed`
    /// never verifies signatures, so the signature segment can be anything.
    fn jwt_with_iat(iat: i64) -> String {
        use base64::Engine as _;
        let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let header = enc.encode(br#"{"alg":"ES256","typ":"JWT"}"#);
        let payload = enc.encode(format!(r#"{{"iat":{iat}}}"#).as_bytes());
        format!("{header}.{payload}.c2ln")
    }

    /// The regression that motivated comparing `iat`: a replay only makes
    /// sense with a token newer than the one that was just rejected. An older
    /// token is "different", and the old inequality happily replayed with it,
    /// which is exactly how a working exchange turned into a second 407.
    #[test]
    fn an_older_token_does_not_count_as_a_refresh() {
        let older = jwt_with_iat(1_700_000_000);
        let newer = jwt_with_iat(1_700_000_600);
        assert!(refreshed(Some(&newer), Some(&older)));
        assert!(!refreshed(Some(&older), Some(&newer)));
        assert!(!refreshed(Some(&newer), Some(&newer)));
    }

    #[test]
    fn an_unreadable_iat_falls_back_to_a_plain_inequality() {
        // Better to replay once than to hang for the whole hold timeout when
        // the token is opaque; the caller still bounds the attempt count.
        assert!(refreshed(Some("opaque-but-different"), Some("also-opaque")));
        assert!(!refreshed(Some("same"), Some("same")));
    }

    #[tokio::test]
    async fn wait_for_refresh_returns_when_token_changes() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let calls = Arc::new(AtomicUsize::new(0));
        let c = calls.clone();
        let read = move || {
            let n = c.fetch_add(1, Ordering::SeqCst);
            if n >= 2 {
                Some("new".to_string())
            } else {
                Some("old".to_string())
            }
        };
        let ok = wait_for_refresh(
            read,
            Some("old".to_string()),
            std::time::Duration::from_secs(2),
            std::time::Duration::from_millis(5),
        )
        .await;
        assert!(ok);
    }

    #[tokio::test]
    async fn wait_for_refresh_times_out_without_change() {
        let read = || Some("old".to_string());
        let ok = wait_for_refresh(
            read,
            Some("old".to_string()),
            std::time::Duration::from_millis(50),
            std::time::Duration::from_millis(10),
        )
        .await;
        assert!(!ok);
    }

    fn grant(json: &str) -> Result<TokenGrant> {
        TokenGrant::parse(&serde_json::from_str(json).expect("valid json"))
    }

    /// The happy path: every field the official `parseTokenResponse` requires
    /// must survive into `TokenGrant`, because `expires_in` and `scope` both
    /// have downstream consumers (the session clock and the token cache).
    #[test]
    fn token_grant_reads_all_four_fields() {
        let g = grant(
            r#"{"access_token":"eyJhbGciOi.eyJzdWIiOi.sig","token_type":"Bearer",
                "expires_in":3600,"scope":"sse-zta-sso-reauth"}"#,
        )
        .expect("a complete response must parse");
        assert_eq!(g.access_token, "eyJhbGciOi.eyJzdWIiOi.sig");
        assert_eq!(g.token_type, "Bearer");
        assert_eq!(g.expires_in, 3600);
        assert_eq!(g.scope, "sse-zta-sso-reauth");
    }

    /// A token response without a token is the single most common failure
    /// shape: the endpoint answers `200` with an error document. It must not
    /// slip through as an empty bearer.
    #[test]
    fn token_grant_rejects_missing_or_empty_access_token() {
        let missing = grant(r#"{"token_type":"Bearer","expires_in":3600}"#);
        assert!(missing.is_err(), "absent access_token must fail");

        let empty = grant(r#"{"access_token":"","token_type":"Bearer","expires_in":3600}"#);
        assert!(empty.is_err(), "empty access_token must fail");

        let null = grant(r#"{"access_token":null,"token_type":"Bearer","expires_in":3600}"#);
        assert!(null.is_err(), "null access_token must fail");
    }

    /// `expires_in=0` is what a confused server returns when it hands back a
    /// session that has already ended. Accepting it means every later request
    /// is born expired, and the caller cannot tell that apart from a token the
    /// proxy simply dislikes — the exact ambiguity that produced the old
    /// `next refresh in 31535699s` bug.
    #[test]
    fn token_grant_rejects_zero_lifetime() {
        let zero = grant(r#"{"access_token":"t","token_type":"Bearer","expires_in":0}"#);
        let err = zero.expect_err("expires_in=0 must be rejected");
        assert!(
            err.to_string().contains("dead token"),
            "error should name the cause, got: {err}"
        );
    }

    /// Some gateways send `expires_in` as a JSON string. Refusing it would
    /// turn a perfectly good token into a hard failure, so accept both, but
    /// still require the field to exist and to be a number.
    #[test]
    fn token_grant_accepts_stringy_expires_in_but_requires_it() {
        let stringy = grant(r#"{"access_token":"t","expires_in":"1800"}"#)
            .expect("string expires_in must be coerced");
        assert_eq!(stringy.expires_in, 1800);

        let absent = grant(r#"{"access_token":"t","token_type":"Bearer"}"#);
        assert!(absent.is_err(), "absent expires_in must fail");

        let junk = grant(r#"{"access_token":"t","expires_in":"soon"}"#);
        assert!(junk.is_err(), "non-numeric expires_in must fail");
    }

    /// `token_type` is case-insensitive in practice; anything that is not
    /// Bearer means the endpoint answered with the wrong kind of credential.
    #[test]
    fn token_grant_normalises_token_type_case_but_rejects_other_schemes() {
        for ty in ["Bearer", "bearer", "BEARER"] {
            let json = format!(r#"{{"access_token":"t","token_type":"{ty}","expires_in":60}}"#);
            assert!(grant(&json).is_ok(), "token_type={ty} should be accepted");
        }
        let wrong = grant(r#"{"access_token":"t","token_type":"MAC","expires_in":60}"#);
        let err = wrong.expect_err("non-Bearer token_type must be rejected");
        assert!(
            err.to_string().contains("MAC"),
            "error should quote the offending type, got: {err}"
        );
    }

    /// A missing scope is a tenant difference, not a dead token: it parses,
    /// and leaves the scope empty so the caller can substitute the one from
    /// the 407 challenge.
    #[test]
    fn token_grant_tolerates_a_missing_scope() {
        let g = grant(r#"{"access_token":"t","token_type":"Bearer","expires_in":60}"#)
            .expect("missing scope must not be fatal");
        assert!(g.scope.is_empty());
    }

    /// The live challenge from this deployment, trimmed. Both halves of the
    /// cache key must come out intact: the realm (`sse-zta-sso-saml`) and the
    /// scope (`sse-zta-sso-reauth`) are different fields and must not be
    /// confused, which is easy to do when both are called "scope".
    const LIVE_CHALLENGE: &str = "Bearer realm=sse-zta-sso-saml,scope=sse-zta-sso-reauth,\
        authorizeurl=https://login.ztna.sse.cisco.com/authorize?upn=someone@example.com,\
        tokenurl=client.ztna.sse.cisco.com/oauth2/v1/token,\
        callbackurl=https://login.ztna.sse.cisco.com/callback,cookiename=AUTHCODE_SSO_JWT";

    #[test]
    fn scope_is_read_from_the_challenge_not_the_realm() {
        assert_eq!(scope_from_challenge(LIVE_CHALLENGE), Some("sse-zta-sso-reauth"));
        // A realm-only challenge is not cacheable: substituting a default would
        // let two unrelated realms share one entry.
        assert_eq!(scope_from_challenge("Bearer realm=sse-zta-sso-saml"), None);
        assert_eq!(scope_from_challenge("Bearer realm=x,scope="), None);
        assert_eq!(scope_from_challenge(""), None);
    }

    #[test]
    fn resource_is_optional_in_the_challenge() {
        // The live challenge carries no `resource=`; the caller must supply the
        // CONNECT authority instead, so this must be a clean `None`.
        assert_eq!(resource_from_challenge(LIVE_CHALLENGE), None);
        let with = "Bearer realm=r,scope=s,resource=10.51.115.22:25000";
        assert_eq!(resource_from_challenge(with), Some("10.51.115.22:25000"));
    }
}
