//! Minimal Chrome DevTools Protocol client used by `reauth`.
//!
//! The enrollment flow captures the SSO cookie with a Python helper, which
//! costs `python` + `websockets` on every target machine. Re-authentication is
//! an interactive, per-user operation, so this module speaks the small subset
//! of CDP we need (HTTP `/json` discovery plus one WebSocket command) directly
//! and works on a clean Windows box with only a Chromium-family browser.

use anyhow::{bail, Context, Result};
use base64::Engine as _;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const DEFAULT_COOKIE: &str = "AUTHCODE_SSO_JWT";
/// The proxy re-auth cookie only works after the browser flow minted an
/// authorization code; a cookie without this claim is an earlier SSO artifact.
const REQUIRED_CLAIM: &str = "authorization_code";

/// A dedicated browser instance with remote debugging enabled.
///
/// The profile directory is deliberately persistent: it keeps the IdP session
/// across re-authentications, so later logins usually skip the password form.
pub struct BrowserSession {
    child: Child,
    port: u16,
    pub profile: std::path::PathBuf,
}

impl BrowserSession {
    pub fn launch(url: &str) -> Result<Self> {
        let (prog, base_args) =
            crate::control::browser::AutoCookieCapture::detect_browser()
                .context("no Chromium-family browser found (Edge/Chrome/Brave)")?;
        let port = free_port();
        let profile = profile_dir();
        std::fs::create_dir_all(&profile)
            .with_context(|| format!("failed to create browser profile {}", profile.display()))?;

        let mut cmd = Command::new(&prog);
        for a in &base_args {
            cmd.arg(a);
        }
        cmd.arg(format!("--user-data-dir={}", profile.display()))
            .arg(format!("--remote-debugging-port={port}"))
            .arg("--remote-allow-origins=*")
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg(url)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = cmd
            .spawn()
            .with_context(|| format!("failed to launch {prog:?}"))?;
        Ok(Self {
            child,
            port,
            profile,
        })
    }

    /// Poll the browser until `cookie` appears with the `authorization_code`
    /// claim. Returns `Ok(None)` when the timeout expires first.
    pub async fn wait_for_cookie(
        &mut self,
        cookie: &str,
        timeout: Duration,
    ) -> Result<Option<String>> {
        let deadline = Instant::now() + timeout;

        // Wait for the DevTools endpoint while the browser starts.
        loop {
            if Instant::now() >= deadline {
                return Ok(None);
            }
            if self.child.try_wait()?.is_some() {
                bail!("browser exited before the DevTools endpoint came up");
            }
            if http_get(self.port, "/json/version").await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }

        loop {
            if Instant::now() >= deadline {
                return Ok(None);
            }
            if self.child.try_wait()?.is_some() {
                bail!("browser exited during SSO");
            }
            match http_get(self.port, "/json").await {
                Ok(body) => {
                    if let Ok(serde_json::Value::Array(tabs)) =
                        serde_json::from_str::<serde_json::Value>(&body)
                    {
                        tracing::debug!("DevTools /json: {} target(s)", tabs.len());
                        for tab in tabs {
                            if tab.get("type").and_then(|v| v.as_str()) != Some("page") {
                                continue;
                            }
                            let Some(ws) =
                                tab.get("webSocketDebuggerUrl").and_then(|v| v.as_str())
                            else {
                                continue;
                            };
                            match read_cookie_from_target(ws, cookie).await {
                                Ok(Some(value)) => return Ok(Some(value)),
                                Ok(None) => {}
                                Err(e) => tracing::debug!("CDP target {ws}: {e:#}"),
                            }
                        }
                    } else {
                        tracing::debug!("DevTools /json was not a JSON array");
                    }
                }
                Err(e) => tracing::debug!("DevTools /json failed: {e:#}"),
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
    /// Best-effort graceful shutdown of the browser we launched. `Drop` kills
    /// the process tree as a fallback when this cannot reach DevTools.
    pub async fn shutdown(&mut self) {
        let Ok(version) = http_get(self.port, "/json/version").await else {
            return;
        };
        let Ok(version) = serde_json::from_str::<serde_json::Value>(&version) else {
            return;
        };
        let Some(ws) = version.get("webSocketDebuggerUrl").and_then(|v| v.as_str()) else {
            return;
        };
        if let Ok(mut stream) = ws_connect(ws).await {
            let _ = send_frame(&mut stream, 0x1, br#"{"id":1,"method":"Browser.close"}"#).await;
        }
    }
}

impl Drop for BrowserSession {
    fn drop(&mut self) {
        // Chromium spawns the real browser process as a child of the launcher
        // and `Child::kill` only terminates the launcher, leaving the browser
        // (and the profile lock) behind. Kill the whole tree on Windows.
        #[cfg(target_os = "windows")]
        {
            let pid = self.child.id().to_string();
            let _ = Command::new("taskkill")
                .args(["/PID", pid.as_str(), "/T", "/F"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn read_cookie_from_target(ws_url: &str, cookie: &str) -> Result<Option<String>> {
    let mut stream = ws_connect(ws_url).await?;

    send_frame(&mut stream, 0x1, br#"{"id":1,"method":"Network.getAllCookies"}"#).await?;

    let deadline = Instant::now() + Duration::from_secs(4);
    let mut message = Vec::new();
    while Instant::now() < deadline {
        let Ok(Ok((fin, opcode, payload))) =
            tokio::time::timeout(Duration::from_secs(2), read_frame(&mut stream)).await
        else {
            continue;
        };
        match opcode {
            0x9 => send_frame(&mut stream, 0xA, &payload).await?,
            0x8 => break,
            0x1 | 0x0 => {
                message.extend_from_slice(&payload);
                if !fin {
                    continue;
                }
                // Take an owned copy before clearing the buffer.
                let text = String::from_utf8_lossy(&message).to_string();
                message.clear();
                let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                    continue;
                };
                if value.get("id").and_then(|i| i.as_u64()) != Some(1) {
                    continue;
                }
                let Some(cookies) = value.pointer("/result/cookies").and_then(|c| c.as_array())
                else {
                    return Ok(None);
                };
                tracing::debug!("CDP cookie scan: {} cookie(s)", cookies.len());
                for c in cookies {
                    if c.get("name").and_then(|n| n.as_str()) != Some(cookie) {
                        continue;
                    }
                    let Some(value) = c.get("value").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    if crate::dataplane::proxy_auth::decode_jwt_payload(value)
                        .and_then(|p| p.get(REQUIRED_CLAIM).and_then(|v| v.as_str()).map(str::to_string))
                        .is_some()
                    {
                        return Ok(Some(value.to_string()));
                    }
                    tracing::debug!("CDP: {cookie} present without the {REQUIRED_CLAIM} claim yet");
                }
                return Ok(None);
            }
            _ => {}
        }
    }
    Ok(None)
}

/// Open a WebSocket to a DevTools target (`ws://host:port/path`) and verify
/// the `Sec-WebSocket-Accept` value.
async fn ws_connect(ws_url: &str) -> Result<TcpStream> {
    let rest = ws_url.strip_prefix("ws://").context("unexpected DevTools URL")?;
    let (authority, path) = rest
        .split_once('/')
        .map(|(a, p)| (a, format!("/{p}")))
        .context("malformed DevTools URL")?;

    let mut stream = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(authority))
        .await
        .context("DevTools connect timed out")??;

    let key = {
        use rand::RngCore;
        let mut bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut bytes);
        base64::engine::general_purpose::STANDARD.encode(bytes)
    };
    let request = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {authority}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await?;

    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut byte))
            .await
            .context("DevTools handshake timed out")??;
        if n == 0 {
            bail!("DevTools closed during handshake");
        }
        head.push(byte[0]);
        if head.len() > 16 * 1024 {
            bail!("oversized DevTools handshake");
        }
    }
    let head = String::from_utf8_lossy(&head);
    if !head.starts_with("HTTP/1.1 101") {
        bail!("DevTools refused the WebSocket upgrade");
    }
    let expected = {
        let mut buf = key.into_bytes();
        buf.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &buf);
        base64::engine::general_purpose::STANDARD.encode(digest.as_ref())
    };
    let head_lower = head.to_ascii_lowercase();
    if !head_lower.contains(&format!("sec-websocket-accept: {}", expected.to_ascii_lowercase())) {
        bail!("DevTools WebSocket accept mismatch");
    }
    Ok(stream)
}

async fn http_get(port: u16, path: &str) -> Result<String> {
    let fetch = async {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await?;

        // Read the head, then exactly Content-Length bytes. DevTools may keep
        // the connection open, so `read_to_end` alone is not reliable here.
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break None;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                break Some(pos + 4);
            }
            if buf.len() > 256 * 1024 {
                bail!("oversized DevTools response head");
            }
        };
        let Some(header_end) = header_end else {
            bail!("DevTools closed before sending response headers");
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let mut body = buf[header_end..].to_vec();
        let mut content_len = None;
        for line in head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse::<usize>().ok();
                }
            }
        }
        match content_len {
            Some(len) => {
                while body.len() < len {
                    let n = stream.read(&mut chunk).await?;
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&chunk[..n]);
                }
                body.truncate(len);
            }
            None => {
                let mut rest = Vec::new();
                let _ = stream.read_to_end(&mut rest).await;
                body.extend_from_slice(&rest);
            }
        }
        Ok::<String, anyhow::Error>(String::from_utf8_lossy(&body).to_string())
    };
    tokio::time::timeout(Duration::from_secs(2), fetch)
        .await
        .context("DevTools HTTP timeout")?
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Send one masked client frame (text, ping, pong or close).
async fn send_frame(stream: &mut TcpStream, opcode: u8, payload: &[u8]) -> Result<()> {
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x80 | (opcode & 0x0f));
    let len = payload.len();
    if len < 126 {
        frame.push(0x80 | len as u8);
    } else if len <= u16::MAX as usize {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    let mask: [u8; 4] = rand::random();
    frame.extend_from_slice(&mask);
    for (i, b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i % 4]);
    }
    stream.write_all(&frame).await?;
    stream.flush().await?;
    Ok(())
}

/// Read one server frame; returns `(fin, opcode, payload)`.
async fn read_frame(stream: &mut TcpStream) -> Result<(bool, u8, Vec<u8>)> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    let fin = header[0] & 0x80 != 0;
    let opcode = header[0] & 0x0f;
    let masked = header[1] & 0x80 != 0;
    let mut len = (header[1] & 0x7f) as u64;
    if len == 126 {
        let mut b = [0u8; 2];
        stream.read_exact(&mut b).await?;
        len = u16::from_be_bytes(b) as u64;
    } else if len == 127 {
        let mut b = [0u8; 8];
        stream.read_exact(&mut b).await?;
        len = u64::from_be_bytes(b);
    }
    if len > 4 * 1024 * 1024 {
        bail!("DevTools frame too large ({len} bytes)");
    }
    let mut mask = [0u8; 4];
    if masked {
        stream.read_exact(&mut mask).await?;
    }
    let mut payload = vec![0u8; len as usize];
    stream.read_exact(&mut payload).await?;
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    Ok((fin, opcode, payload))
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap_or(9339)
}

fn profile_dir() -> std::path::PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        return std::path::PathBuf::from(local)
            .join("open-cisco-zta")
            .join("browser");
    }
    std::env::temp_dir().join("open-cisco-zta-browser")
}

#[cfg(test)]
mod tests {
    #[test]
    fn required_claim_only_accepts_authorization_code_cookies() {
        use base64::Engine as _;
        let enc = |s: &str| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s.as_bytes())
        };
        let with_code = format!(
            "{}.{}.{}",
            enc(r#"{"alg":"none"}"#),
            enc(r#"{"authorization_code":"abc"}"#),
            enc("sig")
        );
        let without = format!(
            "{}.{}.{}",
            enc(r#"{"alg":"none"}"#),
            enc(r#"{"dev_reg_url":"x"}"#),
            enc("sig")
        );
        assert!(crate::dataplane::proxy_auth::decode_jwt_payload(&with_code)
            .and_then(|p| p.get("authorization_code").map(|_| ()))
            .is_some());
        assert!(crate::dataplane::proxy_auth::decode_jwt_payload(&without)
            .and_then(|p| p.get("authorization_code").map(|_| ()))
            .is_none());
    }
}
