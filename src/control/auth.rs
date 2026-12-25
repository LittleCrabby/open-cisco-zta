//! `auth` / `reauth` subcommands for 407 proxy SSO re-authentication.
//!
//! A `407` challenge carries an `authorizeurl` and `callbackurl`. Completing
//! that browser flow yields an `AUTHCODE_SSO_JWT` cookie containing an
//! `authorization_code`, which is exchanged at the challenge's `tokenurl` over
//! the device mTLS identity for a session token stored in `proxy_auth_token`.
//! Both commands are cross-platform: `reauth` drives the persistent Chromium
//! profile over CDP, `auth` accepts a pasted cookie or token file.

use anyhow::{bail, Context, Result};
use crate::config::ConfigManager;
use crate::control::cdp;
use crate::dataplane::proxy_auth;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)
}

/// Resolve a pasted `AUTHCODE_SSO_JWT` cookie (or a plain session token) into
/// the final session token and persist it to `proxy_auth_token`.
async fn exchange_cookie_and_store(mgr: &ConfigManager, raw: &str) -> Result<String> {
    let token = raw.trim().trim_matches('"').trim().to_string();
    let dir = mgr.base_dir().to_path_buf();

    let effective = if let Some(payload) = proxy_auth::decode_jwt_payload(&token) {
        if let Some(code) = payload.get("authorization_code").and_then(|v| v.as_str()) {
            let (host, path, callback) = proxy_auth::stored_token_endpoint();
            tracing::info!(
                "Detected authorization_code cookie; exchanging at https://{host}{path} (mTLS device identity)..."
            );
            let enrollment_id = mgr
                .load_enrollment()
                .map(|e| e.ztna_device_id)
                .unwrap_or_default();
            let grant = proxy_auth::exchange_auth_code(
                code,
                &host,
                &path,
                &callback,
                if enrollment_id.is_empty() {
                    "00000000-0000-0000-0000-000000000000"
                } else {
                    &enrollment_id
                },
            )
            .await?;
            tracing::info!(
                "[+] Exchange succeeded, session token ({} chars, expires_in={}s, scope={})",
                grant.access_token.len(),
                grant.expires_in,
                if grant.scope.is_empty() {
                    "<none>"
                } else {
                    &grant.scope
                }
            );
            grant.access_token
        } else {
            token
        }
    } else {
        token
    };

    let segments = effective.split('.').count();
    if segments < 2 {
        bail!(
            "Token does not look like a JWT ({} chars, {} segments)",
            effective.len(),
            segments
        );
    }
    let path = dir.join(proxy_auth::TOKEN_FILE);
    write_private(&path, format!("{}\n", effective).as_bytes())?;
    // Make the running client pick it up without a restart.
    proxy_auth::reload_from_disk();
    Ok(effective)
}

pub async fn cmd_auth(mgr: &ConfigManager, token_file: Option<PathBuf>) -> Result<()> {
    let dir = mgr.base_dir().to_path_buf();
    let reauth_path = dir.join(proxy_auth::REAUTH_URL_FILE);
    if let Ok(url) = std::fs::read_to_string(&reauth_path) {
        println!("SSO re-authentication URL:");
        println!("  {}", url.trim());
        println!("Open it, finish the corporate login, then copy the AUTHCODE_SSO_JWT cookie.\n");
    } else {
        println!("No 407 challenge recorded yet; run `run --proxy-only` once to obtain one.\n");
    }

    let raw = if let Some(path) = token_file {
        std::fs::read_to_string(&path)
            .with_context(|| format!("Failed to read token file {}", path.display()))?
    } else {
        print!("Paste the 'AUTHCODE_SSO_JWT' token here: ");
        io::stdout().flush()?;
        let mut buf = String::new();
        io::stdin().read_line(&mut buf)?;
        buf
    };

    let effective = exchange_cookie_and_store(mgr, &raw).await?;
    println!(
        "[+] Stored proxy SSO token ({} chars) at {}",
        effective.len(),
        dir.join(proxy_auth::TOKEN_FILE).display()
    );
    println!("    The running client reloads it on the next request.");
    Ok(())
}

pub async fn cmd_reauth(
    mgr: &ConfigManager,
    timeout: u64,
    no_browser: bool,
    token_file: Option<PathBuf>,
) -> Result<()> {
    if let Some(path) = token_file {
        return cmd_auth(mgr, Some(path)).await;
    }
    if no_browser {
        return cmd_auth(mgr, None).await;
    }

    let dir = mgr.base_dir().to_path_buf();
    let url_path = dir.join(proxy_auth::REAUTH_URL_FILE);
    let url = match std::fs::read_to_string(&url_path) {
        Ok(u) if !u.trim().is_empty() => u.trim().to_string(),
        _ => bail!(
            "No 407 challenge recorded yet at {}. Trigger one through the proxy, or run `reauth --no-browser`.",
            url_path.display()
        ),
    };

    println!("Opening a dedicated browser profile for Cisco SSO...");
    println!("Complete the login in that window; the cookie is captured automatically.");
    let mut session = match cdp::BrowserSession::launch(&url) {
        Ok(session) => session,
        Err(e) => bail!(
            "could not open a browser for automatic capture ({e:#}); \
             no interactive stdin is available when reauth is launched by the service"
        ),
    };
    // The profile is persistent and AUTHCODE_SSO_JWT is a session cookie, so
    // the previous re-auth's code may still be sitting there. Never accept it:
    // re-exchanging a spent code cannot mint a fresh authentication session.
    let stale = session.current_cookie_value(cdp::DEFAULT_COOKIE).await;
    if stale.is_some() {
        tracing::info!(
            "re-auth: ignoring the {} left over from the previous login",
            cdp::DEFAULT_COOKIE
        );
    }
    let captured = session
        .wait_for_cookie(
            cdp::DEFAULT_COOKIE,
            stale.as_deref(),
            std::time::Duration::from_secs(timeout),
        )
        .await;
    let profile = session.profile.clone();
    session.shutdown().await;
    drop(session);

    match captured {
        Ok(Some(cookie)) => {
            let token = exchange_cookie_and_store(mgr, &cookie).await?;
            println!(
                "[+] Re-authentication complete: stored {} chars at {}",
                token.len(),
                dir.join(proxy_auth::TOKEN_FILE).display()
            );
            Ok(())
        }
        Ok(None) => bail!(
            "timed out after {timeout}s waiting for {}; \
             browser profile kept at {}",
            cdp::DEFAULT_COOKIE,
            profile.display()
        ),
        Err(e) => bail!(
            "browser capture failed ({e:#}); \
             browser profile kept at {}",
            profile.display()
        ),
    }
}
