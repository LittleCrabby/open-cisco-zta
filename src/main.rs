use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use open_cisco_zta::config::ConfigManager;
use open_cisco_zta::control::{ConfigSync, SyncResult};
use open_cisco_zta::crypto::inspect_certificate;
use open_cisco_zta::dataplane::mux::Http2MuxTransport;
use open_cisco_zta::dataplane::router::RouteMatcher;
use open_cisco_zta::dataplane::proxy_auth;
use open_cisco_zta::dataplane::socks5::Socks5Server;
use open_cisco_zta::net::{DnsServer, FakeIpPool, SystemRouteManager, TunDevice};
use open_cisco_zta::plugins::OsProfile;
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(name = "open-cisco-zta")]
#[command(author, version = concat!(env!("CARGO_PKG_VERSION"), " (git: ", env!("OPEN_CISCO_ZTA_GIT_HASH"), ")"))]
#[command(about = "High-performance alternative client for Cisco Secure Access ZTNA")]
struct Cli {
    #[arg(short, long, help = "Custom configuration directory path")]
    config_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    #[command(about = "Replay the Umbrella device registration (devices.api.umbrella.com) using persisted sso_jwt.txt + dpop_key.pem; verifies the 4-key schema {client_generated_id, module_type_id:57, module_independent_device_id, timestamp}")]
    DevReg {
        /// Reuse the client_generated_id already recorded in dr_jwt.txt (module_device_id) instead of minting a new UUID
        #[arg(long, default_value_t = false)]
        reuse_id: bool,
    },
    DhaDone {
        /// Path to the DHA enroll init JWT whose registration completed
        #[arg(long, default_value = None)]
        jwt: Option<PathBuf>,

        /// URL path under the dha_base_url host
        #[arg(long, default_value = "dhaEnrollDone")]
        path: String,

        /// Request body kind: empty | jwt | txid
        #[arg(long, default_value = "empty")]
        body: String,

        /// Full URL override (bypasses dha_base_url)
        #[arg(long, default_value = None)]
        url: Option<String>,

        /// htu claim override (official signs htu from dha_base_url host,
        /// independent of the POST target URL). Default: same as POST url.
        #[arg(long, default_value = None)]
        htu: Option<String>,

        /// Authorization bearer token kind: init (default) | sso | dr
        #[arg(long, default_value = "init")]
        auth: String,

        /// dha_enroll_ath claim value kind: hash | raw | done | done-raw |
        /// dha-hash | enroll-hash | txid | txid-raw
        #[arg(long, default_value = "hash")]
        ath: String,

        /// Include elb_ath and dr_ath claims in the proof
        #[arg(long, default_value = "false")]
        elbdr: bool,

        /// Override x-zta-enrollment-id header value
        #[arg(long, default_value = None)]
        enrollment_id: Option<String>,

        /// Sign the DPoP proof with this CNG KSP key (notification variant:
        /// proof signed by the DHA enrollment key = dha_pub_key_hash owner)
        #[arg(long, default_value = None)]
        reg_sig_key: Option<String>,
    },

    #[command(about = "Display current enrollment, routing rules, and certificate status")]
    Status,

    #[command(about = "Re-run dhaEnrollInit using persisted SSO/DR/DPoP credentials; optionally override dha_enroll_pubkey with a PEM file")]
    DhaInit {
        #[arg(long, help = "PEM file whose public key is sent as dha_enroll_pubkey")]
        pubkey: Option<PathBuf>,
    },

    #[command(about = "Duo-side device registration (registration/complete) using the persisted init JWT; TPM computer key signs the payload")]
    DhaRegister {
        /// Registration signature mode: ksp (default) | single | none
        #[arg(long, default_value = "ksp")]
        reg_sig: String,
        /// CNG KSP key name used to sign registration_signature (ksp mode)
        #[arg(long, default_value = "zta-forged-enroll-01")]
        reg_sig_key: String,
    },

    #[command(about = "Trigger a ConfigSync request to Cisco ZTNA proxy")]
    Sync,

    #[command(about = "Run the ACME certificate issuance using the persisted done-jwt (DPoP key auto-matched from dha_pub_key_hash)")]
    Acme {
        /// CNG KSP key name used if dha_pub_key_hash is bound to a CNG container
        #[arg(long, default_value = "zta-forged-enroll-01")]
        reg_sig_key: String,
    },

    #[command(about = "RENEWAL: run the ACME ztna-c-renew flow with the official client certificate key (auto-discovers the cert + CNG container in LocalMachine\\MY)")]
    AcmeRenew {
        /// Device id filter for certificate lookup (default: newest time-valid ZTNA cert)
        #[arg(long, default_value = None)]
        device_id: Option<String>,

        /// x-zta-enrollment-id override (default: device id, accepted by the DPoP layer)
        #[arg(long, default_value = None)]
        enrollment_id: Option<String>,

        /// CNG key container override (default: read from the certificate's key prov info)
        #[arg(long, default_value = None)]
        key_container: Option<String>,

        /// CNG provider override (default: read from the certificate's key prov info)
        #[arg(long, default_value = None)]
        key_provider: Option<String>,

        /// Leaf certificate PEM override (default: from the certificate store)
        #[arg(long, default_value = None)]
        leaf_cert: Option<PathBuf>,

        /// Intermediate certificate PEM override (default: searched in local-machine stores)
        #[arg(long, default_value = None)]
        intermediate_cert: Option<PathBuf>,

        /// Output directory for the renewed cert/key pair (default: config dir)
        #[arg(long, default_value = None)]
        output_dir: Option<PathBuf>,
    },

    #[command(about = "Send a single DHA posture attestation POST directly (replaces the DHA.SSE.Trigger pipe round-trip; no Duo Desktop needed at runtime)")]
    PosturePost {
        /// ztnaDeviceId whose Duo computer key signs the payload (default: auto-discover)
        #[arg(long)]
        device_id: Option<String>,
    },

    #[command(about = "Run the ZTNA daemon (TUN interface and/or local SOCKS5h proxy)")]
    Run {
        #[arg(
            long,
            help = "Run in non-root user proxy mode (only SOCKS5h, no TUN or system routes)"
        )]
        proxy_only: bool,

        #[arg(
            long,
            default_value = "127.0.0.1:1080",
            help = "Listen address for local SOCKS5h server"
        )]
        socks_addr: SocketAddr,

        #[arg(
            long,
            default_value = "127.0.0.1:1053",
            help = "Listen address for embedded Fake-IP DNS server"
        )]
        dns_addr: SocketAddr,

        #[arg(
            long,
            default_value = "1.1.1.1:53",
            help = "Upstream DNS resolver for non-corporate domains"
        )]
        upstream_dns: SocketAddr,

        #[arg(
            long,
            default_value = "ztna0",
            help = "Virtual TUN interface name"
        )]
        tun_name: String,

        #[arg(
            long,
            default_value = "100.64.0.1",
            help = "IPv4 address assigned to TUN interface"
        )]
        tun_ip: Ipv4Addr,

        #[arg(
            long = "os-profile",
            alias = "spoof-os",
            value_enum,
            help = "Override OS profile / posture spoofing (auto, linux, windows). Defaults to enrollment profile"
        )]
        os_profile: Option<OsProfile>,

        #[arg(
            short,
            long,
            help = "Force start even if official Cisco Secure Client is detected or running"
        )]
        force: bool,
    },

    #[command(about = "Bootstrap new client enrollment")]
    Enroll {
        #[arg(long, help = "Pass the SSO JWT token directly (optional)")]
        token: Option<String>,

        #[arg(
            long,
            help = "Wait for an SSO JWT token in this local file (optional)"
        )]
        token_file: Option<PathBuf>,

        #[arg(
            long = "os-profile",
            alias = "spoof-os",
            value_enum,
            default_value = "auto",
            help = "OS profile / posture spoofing (auto, linux, windows)"
        )]
        os_profile: OsProfile,

        #[arg(
            long,
            help = "Allow running enrollment with root/sudo privileges (not recommended)"
        )]
        allow_root: bool,
    },

    #[command(about = "Import enrollment & config from an installed official Cisco Secure Client, reusing its Windows certificate-store (TPM) mTLS identity")]
    ImportOfficial {
        #[arg(long, help = "Path to an official enrollment JSON (auto-detected when omitted)")]
        enrollment: Option<PathBuf>,

        #[arg(long, help = "Path to an official cached ztnaConfig JSON (auto-detected when omitted)")]
        config: Option<PathBuf>,
    },

    #[command(about = "Store the AUTHCODE_SSO_JWT token used for Cisco ZTNA proxy SSO re-authentication")]
    Auth {
        #[arg(long, help = "Read the token from this file instead of prompting")]
        token_file: Option<PathBuf>,
    },

    #[command(about = "Create a TPM-resident ECDSA P-256 key under the Duo storage primary and write the private/public blobs (Duo computer-key format)")]
    TpmCreateKey {
        #[arg(long, default_value = r"C:\ProgramData\Duo\Keys", help = "Directory to write privatekey-* / publickey-*")]
        out_dir: PathBuf,

        #[arg(long, help = "File-name suffix (default: current unix timestamp)")]
        suffix: Option<String>,

        #[arg(long, help = "Overwrite existing files")]
        force: bool,

        #[arg(long, help = "Sign a test message with the new key and report the result")]
        sign_test: bool,
    },

    #[command(about = "Re-authenticate the ZTNA proxy via browser SSO: opens a dedicated browser, captures AUTHCODE_SSO_JWT, exchanges it over mTLS, and stores the session token")]
    Reauth {
        #[arg(long, default_value_t = 600, help = "Seconds to wait for the browser SSO to finish")]
        timeout: u64,

        #[arg(long, help = "Skip the browser and paste the cookie manually")]
        no_browser: bool,

        #[arg(long, help = "Read the SSO cookie from this file instead of the browser")]
        token_file: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let config_mgr = if let Some(dir) = cli.config_dir {
        ConfigManager::with_dir(dir)
    } else {
        ConfigManager::new()
    };

    proxy_auth::init(config_mgr.base_dir());
    open_cisco_zta::dataplane::proxy_cookies::init(config_mgr.base_dir());

    // Non-blocking update check:
    // 1. Read existing cached release version (instant disk read).
    let cached_update = open_cisco_zta::control::get_cached_update(config_mgr.base_dir());
    // 2. If cache is stale (>24h), spawn a background check task.
    let update_task = open_cisco_zta::control::spawn_background_check(config_mgr.base_dir().to_path_buf());

    let res = match cli.command {
        Commands::Status => cmd_status(&config_mgr).await,
        Commands::DevReg { reuse_id } => cmd_devreg(&config_mgr, reuse_id).await,
        Commands::DhaInit { pubkey } => cmd_dha_init(&config_mgr, pubkey.as_deref()).await,
        Commands::DhaRegister { reg_sig, reg_sig_key } => {
            cmd_dha_register(&config_mgr, &reg_sig, &reg_sig_key).await
        }
        Commands::DhaDone { jwt, path, body, url, htu, ath, elbdr, enrollment_id, auth, reg_sig_key } => {
            cmd_dha_done(&config_mgr, jwt.as_deref(), &path, &body, url.as_deref(), htu.as_deref(), &ath, elbdr, enrollment_id.as_deref(), &auth, reg_sig_key.as_deref()).await
        }
        Commands::Sync => cmd_sync(&config_mgr).await,
        Commands::Acme { reg_sig_key } => cmd_acme(&config_mgr, &reg_sig_key).await,
        Commands::AcmeRenew {
            device_id,
            enrollment_id,
            key_container,
            key_provider,
            leaf_cert,
            intermediate_cert,
            output_dir,
        } => {
            cmd_acme_renew(
                &config_mgr,
                device_id.as_deref(),
                enrollment_id.as_deref(),
                key_container.as_deref(),
                key_provider.as_deref(),
                leaf_cert.as_deref(),
                intermediate_cert.as_deref(),
                output_dir.as_deref(),
            )
            .await
        }
        Commands::PosturePost { device_id } => {
            cmd_posture_post(&config_mgr, device_id.as_deref()).await
        }
        Commands::Run {
            proxy_only,
            socks_addr,
            dns_addr,
            upstream_dns,
            tun_name,
            tun_ip,
            os_profile,
            force,
        } => {
            cmd_run(
                &config_mgr,
                proxy_only,
                socks_addr,
                dns_addr,
                upstream_dns,
                tun_name,
                tun_ip,
                os_profile,
                force,
            )
            .await
        }
        Commands::Enroll {
            token,
            token_file,
            os_profile,
            allow_root,
        } => cmd_enroll(&config_mgr, token, token_file, os_profile, allow_root).await,
        Commands::ImportOfficial { enrollment, config } => {
            cmd_import_official(&config_mgr, enrollment, config).await
        }
        Commands::Auth { token_file } => cmd_auth(&config_mgr, token_file).await,
        Commands::TpmCreateKey {
            out_dir,
            suffix,
            force,
            sign_test,
        } => cmd_tpm_create_key(out_dir, suffix, force, sign_test).await,
        Commands::Reauth {
            timeout,
            no_browser,
            token_file,
        } => cmd_reauth(&config_mgr, timeout, no_browser, token_file).await,
    };

    // Allow a brief window (up to 400ms) for background update task to finish saving cache if pending
    if let Some(task) = update_task {
        let _ = tokio::time::timeout(std::time::Duration::from_millis(400), task).await;
    }

    // Display update banner if a newer version is known
    let latest_to_notify = cached_update.or_else(|| open_cisco_zta::control::get_cached_update(config_mgr.base_dir()));
    if let Some(latest_ver) = latest_to_notify {
        open_cisco_zta::control::print_update_banner(&latest_ver);
    }

    res
}

async fn cmd_status(mgr: &ConfigManager) -> Result<()> {
    println!("=== Open Cisco ZTNA Client Status ===");
    println!("Config Directory: {:?}", mgr.base_dir());
    println!("Client Version  : v{}", env!("CARGO_PKG_VERSION"));
    if let Some(latest) = open_cisco_zta::control::get_cached_update(mgr.base_dir()) {
        println!("Latest Version  : v{} (UPDATE AVAILABLE)", latest);
    } else {
        println!("Latest Version  : Up to date (or check pending)");
    }

    match mgr.load_enrollment() {
        Ok(enrollment) => {
            println!("\n[Enrollment Information]");
            println!("  Organization ID : {}", enrollment.org_id);
            println!("  User ID         : {}", enrollment.user_id);
            println!("  ZTNA Device ID  : {}", enrollment.ztna_device_id);
            println!("  Config Sync URL : {}", enrollment.config_sync_url);
            println!(
                "  Config ETag     : {}",
                enrollment.config_etag.as_deref().unwrap_or("(none)")
            );
            println!(
                "  Sync Interval   : {} min",
                enrollment.config_sync_interval.as_deref().unwrap_or("10")
            );
            println!(
                "  Client Alias    : {}",
                enrollment.client_cert_alias.as_deref().unwrap_or("(none)")
            );
            println!(
                "  OS Profile      : {}",
                enrollment.os_profile.as_deref().unwrap_or("auto")
            );
            let source = match enrollment.cert_source.as_deref() {
                Some("windows-store") => "Windows cert store (TPM / official client)",
                Some(other) => other,
                None => "local PEM (enrolled)",
            };
            println!("  Identity Source : {}", source);
        }
        Err(e) => {
            println!("\n[!] Enrollment info not found: {:?}", e);
        }
    }

    match mgr.load_ztna_config() {
        Ok(ztna_config) => {
            let matcher = RouteMatcher::from_resource_configs(&ztna_config.resource_configs);
            println!("\n[Routing Policies]");
            println!("  CIDR Include Subnets : {}", matcher.cidr_includes_count());
            println!("  FQDN Include Rules   : {}", matcher.fqdn_includes_count());
            println!("  FQDN Exclude Rules   : {}", matcher.fqdn_excludes.len());

            println!("\nSample Corporate CIDRs:");
            for net in matcher.cidr_includes.iter().take(5) {
                println!("    - {}", net);
            }
            if matcher.cidr_includes.len() > 5 {
                println!("    ... and {} more subnets", matcher.cidr_includes.len() - 5);
            }

            println!("\nSample Corporate FQDNs:");
            for fqdn in matcher.fqdn_includes.iter().take(5) {
                match fqdn {
                    open_cisco_zta::dataplane::router::DomainPattern::Exact(e) => {
                        println!("    - {}", e);
                    }
                    open_cisco_zta::dataplane::router::DomainPattern::Wildcard(w) => {
                        println!("    - *.{}", w);
                    }
                }
            }
            if matcher.fqdn_includes.len() > 5 {
                println!("    ... and {} more rules", matcher.fqdn_includes.len() - 5);
            }
        }
        Err(e) => {
            println!("\n[!] ZTNA Config not found: {:?}", e);
        }
    }

    let cert_path = mgr.cert_path();
    let store_identity = mgr
        .load_enrollment()
        .ok()
        .map(|e| e.cert_source.as_deref() == Some("windows-store"))
        .unwrap_or(false);
    println!("\n[Client Certificate]");
    if store_identity {
        // The identity lives in the Windows certificate store (TPM-protected,
        // non-exportable). No PEM file is expected in this mode — report the
        // actual store state instead of a misleading "file not found" warning.
        #[cfg(target_os = "windows")]
        {
            match open_cisco_zta::crypto::rustls_cng::verify_identity() {
                Ok((fp, detail)) => {
                    println!("  Source      : Windows certificate store (LocalMachine\\MY)");
                    println!("  Fingerprint : {}", fp);
                    println!("  Private Key : TPM/CNG, non-exportable - in-place signing OK");
                    println!("  CNG Signing : {}", detail);
                    println!("  TLS backend : rustls (Schannel bypassed)");
                    println!("  PEM files   : not used (identity supplied in place by CNG)");
                }
                Err(e) => println!("  [!] Windows-store identity unavailable: {:?}", e),
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            println!("  [!] 'windows-store' identity requires Windows; no PEM certificate present");
        }
    } else if cert_path.exists() {
        println!("  Certificate Path: {:?}", cert_path);
        match inspect_certificate(&cert_path) {
            Ok(info) => {
                println!("  Subject   : {}", info.subject);
                println!("  Issuer    : {}", info.issuer);
                println!("  Valid From: {}", info.not_before);
                println!("  Valid To  : {}", info.not_after);
                println!("  SAN URIs  :");
                for san in &info.san_entries {
                    println!("    - {}", san);
                }
            }
            Err(e) => {
                println!("  [!] Failed to parse certificate: {:?}", e);
            }
        }
    } else {
        println!("  [!] Client certificate not found at {:?}", cert_path);
        println!("         (Run `open-cisco-zta enroll` to generate client credentials)");
    }

    let key_path = mgr.key_path();
    println!("\n[Client Private Key]");
    if store_identity {
        println!("  Managed by Windows CNG/TPM; no software PEM key is used in this mode.");
    } else if key_path.exists() {
        println!("  Key Path: {:?}", key_path);
    } else {
        println!("  [NOTE] Software PEM key not found at {:?}", key_path);
        println!("         (Run `open-cisco-zta enroll` to generate client credentials)");
    }

    println!("\n======================================");
    Ok(())
}

/// Run the ACME certificate issuance from persisted state (done_jwt.txt).
/// The DPoP signer is auto-matched against the done-jwt `dha_pub_key_hash`
/// (RFC 7638 thumbprint): CNG KSP container, dha_dpop_key.pem, or dpop_key.pem.
async fn cmd_posture_post(mgr: &ConfigManager, device_id: Option<&str>) -> Result<()> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use base64::Engine as _;

    let dir = mgr.base_dir();
    // Device + org ids from the done-jwt (identifiers map), falling back to
    // enrollment.json so the command also works before ACME is attempted.
    let (auto_device, org_id, duo_device_id) = {
        let jwt = fs::read_to_string(dir.join("done_jwt.txt")).ok();
        if let Some(jwt) = jwt {
            let b64 = jwt.trim().trim_matches('"').split('.').nth(1).unwrap_or("");
            let v: serde_json::Value =
                serde_json::from_slice(&B64.decode(b64).unwrap_or_default()).unwrap_or_default();
            let dev = v["ztna_device_id"].as_str().unwrap_or("").to_string();
            let org = v["identifiers"]["urn:cisco:sse:orgid"]
                .as_str()
                .unwrap_or("")
                .to_string();
            let duo = v["duo_device_id"].as_str().unwrap_or("").to_string();
            (dev, org, duo)
        } else {
            let raw = fs::read_to_string(dir.join("enrollment.json"))
                .context("Neither done_jwt.txt nor enrollment.json found")?;
            let v: serde_json::Value = serde_json::from_str(&raw)?;
            (
                v["ztna_device_id"].as_str().unwrap_or("").to_string(),
                v["org_id"].as_str().unwrap_or("").to_string(),
                String::new(),
            )
        }
    };
    let device_id = device_id.map(|s| s.to_string()).filter(|s| !s.is_empty()).unwrap_or(auto_device);
    if org_id.is_empty() {
        anyhow::bail!("could not determine org id");
    }
    println!("Posture attestation: device {device_id} org {org_id}");
    let via = open_cisco_zta::dataplane::posture_report::run_once(
        dir,
        &org_id,
        Some(&device_id),
        Some(duo_device_id.as_str()).filter(|s| !s.is_empty()),
    )
    .await?;
    println!("  Accepted (200) via {via}");
    Ok(())
}

/// Replay the Umbrella device registration using persisted credentials.
/// Schema (reverse-engineered from csc_zta_agent 0x53a050): exactly 4 keys —
/// client_generated_id, module_type_id:57, module_independent_device_id, timestamp.
async fn cmd_devreg(mgr: &ConfigManager, reuse_id: bool) -> Result<()> {
    use open_cisco_zta::control::enroll::EnrollmentService;
    use open_cisco_zta::crypto::dpop::DpopSigner;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use base64::Engine as _;

    let dir = mgr.base_dir();
    let sso_jwt = fs::read_to_string(dir.join("sso_jwt.txt"))
        .context("Missing sso_jwt.txt: run `enroll` first")?
        .trim()
        .trim_matches('"')
        .to_string();
    let dpop_pem = fs::read_to_string(dir.join("dpop_key.pem"))
        .context("Missing dpop_key.pem: run `enroll` first")?;
    let dpop = DpopSigner::from_pem(&dpop_pem).context("Invalid dpop_key.pem")?;

    // Check SSO token validity up front (umbrella rejects expired tokens with 401).
    let claims = EnrollmentService::parse_sso_jwt(&sso_jwt)?;
    let exp: i64 = {
        let b64 = sso_jwt.split('.').nth(1).unwrap_or("");
        let v: serde_json::Value =
            serde_json::from_slice(&B64.decode(b64).unwrap_or_default()).unwrap_or_default();
        v["exp"].as_i64().unwrap_or(0)
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if exp > 0 && now > exp {
        println!("  [!] SSO token EXPIRED (exp {exp} < now {now}) — server will likely 401 this replay.");
        println!("      The schema/HTTP path is still verified; for an accepted replay supply a fresh elb-sso-jwt.");
    }

    let dev_reg_url = claims
        .dev_reg_url
        .clone()
        .unwrap_or_else(|| "https://devices.api.umbrella.com/deployments/v2/ztna".to_string());
    println!("  Device Reg URL : {dev_reg_url}");

    // client_generated_id: reuse the identity already assigned by the server
    // (module_device_id from the previous DR JWT) or mint a fresh UUID.
    let client_gen_id = if reuse_id {
        let dr_jwt = fs::read_to_string(dir.join("dr_jwt.txt"))
            .context("Missing dr_jwt.txt for --reuse-id")?
            .trim()
            .trim_matches('"')
            .to_string();
        let b64 = dr_jwt.split('.').nth(1).unwrap_or("");
        let v: serde_json::Value =
            serde_json::from_slice(&B64.decode(b64).context("invalid dr_jwt payload")?)
                .context("invalid dr_jwt claims")?;
        let id = v["module_device_id"]
            .as_str()
            .unwrap_or("")
            .to_string();
        if id.is_empty() {
            anyhow::bail!("dr_jwt.txt has no module_device_id claim");
        }
        println!("  client_generated_id : {id} (reused from dr_jwt)");
        id
    } else {
        let id = uuid::Uuid::new_v4().to_string();
        println!("  client_generated_id : {id} (fresh)");
        id
    };

    let svc = EnrollmentService::new();
    let (dr_jwt, device_id) = svc
        .register_device(&dev_reg_url, &sso_jwt, &dpop, &client_gen_id)
        .await
        .context("Umbrella device registration replay failed")?;

    println!("  Device Registration: OK");
    println!("  assigned device id : {device_id}");

    // Inspect the DR JWT claims (authz_done is the key signal).
    let b64 = dr_jwt.split('.').nth(1).unwrap_or("");
    let v: serde_json::Value =
        serde_json::from_slice(&B64.decode(b64).unwrap_or_default()).unwrap_or_default();
    println!(
        "  DR JWT: iss={} authz_done={} module_device_id={}",
        v["iss"].as_str().unwrap_or("?"),
        v["authz_done"],
        v["module_device_id"].as_str().unwrap_or("?")
    );

    // Save the fresh DR JWT for follow-up experiments (do not clobber dr_jwt.txt
    // unless it was empty before).
    let out = dir.join("dr_jwt_replay.txt");
    fs::write(&out, &dr_jwt)?;
    println!("  Saved DR JWT to {}", out.display());
    Ok(())
}

async fn cmd_acme(mgr: &ConfigManager, reg_sig_key: &str) -> Result<()> {
    use open_cisco_zta::control::enroll::EnrollmentService;
    use open_cisco_zta::crypto::dpop::DpopSigner;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use base64::Engine as _;

    let dir = mgr.base_dir();
    let auth_jwt = fs::read_to_string(dir.join("done_jwt.txt"))
        .context("Missing done_jwt.txt: run `enroll` + `dha-init --pubkey ...` + injection first")?
        .trim()
        .trim_matches('"')
        .to_string();
    let sso_jwt = fs::read_to_string(dir.join("sso_jwt.txt"))
        .context("Missing sso_jwt.txt: run `enroll` first")?
        .trim()
        .trim_matches('"')
        .to_string();

    let done_claims: serde_json::Value = {
        let b64 = auth_jwt.split('.').nth(1).unwrap_or("");
        serde_json::from_slice(&B64.decode(b64).context("invalid done-jwt payload")?)
            .context("invalid done-jwt claims")?
    };
    let device_id = done_claims["ztna_device_id"]
        .as_str()
        .unwrap_or("unknown")
        .to_string();

    // DPoP signer selection: match dha_pub_key_hash (RFC 7638 jkt) against
    // the CNG container key first, then the persisted PEM keys.
    let target = done_claims["dha_pub_key_hash"].as_str().unwrap_or("").to_string();
    let dpop = if !target.is_empty() {
        let mut matched: Option<DpopSigner> = None;
        #[cfg(windows)]
        if let Ok(cng) = DpopSigner::from_cng(reg_sig_key) {
            if cng.jkt() == target {
                println!("  DPoP signer: CNG KSP key {:?} (jkt match)", reg_sig_key);
                matched = Some(cng);
            }
        }
        if matched.is_none() {
            for name in ["dha_dpop_key.pem", "dpop_key.pem"] {
                if let Ok(pem) = fs::read_to_string(dir.join(name)) {
                    if let Ok(s) = DpopSigner::from_pem(&pem) {
                        if s.jkt() == target {
                            println!("  DPoP signer: {} (jkt match)", name);
                            matched = Some(s);
                            break;
                        }
                    }
                }
            }
        }
        match matched {
            Some(s) => s,
            None => anyhow::bail!(
                "no DPoP key matches dha_pub_key_hash {target} — was enrollInit run with the right --pubkey?"
            ),
        }
    } else if let Ok(pem) = fs::read_to_string(dir.join("dha_dpop_key.pem")) {
        println!("  DPoP signer: dha_dpop_key.pem (no hash claim)");
        DpopSigner::from_pem(&pem)?
    } else {
        anyhow::bail!("no dha_pub_key_hash in done-jwt and no dha_dpop_key.pem")
    };

    // SAN map: done-jwt identifiers are authoritative.
    let mut san_map = std::collections::HashMap::new();
    if let Some(idents) = done_claims["identifiers"].as_object() {
        for (k, v) in idents {
            if let Some(s) = v.as_str() {
                san_map.insert(k.clone(), s.to_string());
            }
        }
    }
    if san_map.is_empty() {
        anyhow::bail!("done-jwt has no identifiers — cannot build ZtnaUriList SANs");
    }

    // ACME directory URL from the SSO JWT claims, or the production default.
    let sso_claims: serde_json::Value = {
        let b64 = sso_jwt.split('.').nth(1).unwrap_or("");
        serde_json::from_slice(&B64.decode(b64).unwrap_or_default()).unwrap_or_default()
    };
    let acme_dir_url = sso_claims["acme_dir_url"]
        .as_str()
        .unwrap_or("https://prod.acme.sse.cisco.com/acme/acme/directory")
        .to_string();

    println!("  Device: {} | ACME dir: {}", device_id, acme_dir_url);

    // Enrollment GUID for x-zta-enrollment-id (DR JWT module_device_key).
    let dr_jwt = fs::read_to_string(dir.join("dr_jwt.txt"))
        .context("Missing dr_jwt.txt: run `enroll` first")?
        .trim()
        .trim_matches('"')
        .to_string();
    let enrollment_id_guid: String = {
        let b64 = dr_jwt.split('.').nth(1).unwrap_or("");
        let v: serde_json::Value =
            serde_json::from_slice(&B64.decode(b64).unwrap_or_default()).unwrap_or_default();
        v["module_device_key"]
            .as_str()
            .and_then(|s| s.split("::").next())
            .unwrap_or(&device_id)
            .to_string()
    };
    println!("  Enrollment ID: {}", enrollment_id_guid);

    let svc = EnrollmentService::new();
    svc.issue_certificate(
        &acme_dir_url,
        &device_id,
        &device_id, // x-zta-enrollment-id: GUID and device_id both accepted at DPoP layer
        &san_map,
        &auth_jwt,
        &dpop,
        dir,
    )
    .await
    .context("ACME certificate issuance failed")?;
    Ok(())
}

/// RENEWAL: run the full ACME order flow for the OFFICIAL enrollment and
/// answer the ztna-c-renew (ztna-renew) challenge with a renewal JWT signed
/// by the official client certificate's CNG (TPM) key. The new certificate
/// chain is written next to the config dir for `run` mode consumption.
///
/// Auto-discovery (default): locate the newest time-valid ZTNA certificate in
/// LocalMachine\MY, read its CNG key container/provider via
/// CERT_KEY_PROV_INFO_PROP_ID, parse device id + SAN URIs from the leaf and
/// find the issuing intermediate in the local-machine stores. All steps can
/// be overridden via explicit arguments.
#[allow(clippy::too_many_arguments)]
async fn cmd_acme_renew(
    mgr: &ConfigManager,
    device_id_filter: Option<&str>,
    enrollment_id_override: Option<&str>,
    key_container_override: Option<&str>,
    key_provider_override: Option<&str>,
    leaf_cert_override: Option<&Path>,
    intermediate_cert_override: Option<&Path>,
    output_dir_override: Option<&Path>,
) -> Result<()> {
    use open_cisco_zta::control::enroll::EnrollmentService;
    use open_cisco_zta::crypto::dpop::DpopSigner;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64};
    use base64::Engine as _;

    let out_dir = output_dir_override
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| mgr.base_dir().to_path_buf());

    // --- Leaf certificate + device id -----------------------------------
    let (leaf_der, device_id, container, provider) = match leaf_cert_override {
        Some(p) => {
            let pem = fs::read_to_string(p)
                .with_context(|| format!("missing cert PEM {:?}", p))?;
            let b64_body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            let der = STANDARD
                .decode(b64_body.trim())
                .with_context(|| format!("bad base64 in {:?}", p))?;
            let x = openssl::x509::X509::from_der(&der)
                .context("failed to parse leaf PEM as X509")?;
            let device_id = x
                .subject_name()
                .entries()
                .find(|e| e.object().nid() == openssl::nid::Nid::COMMONNAME)
                .and_then(|e| e.data().to_string().ok())
                .and_then(|cn| cn.strip_prefix("urn:cisco:sse:ztna:deviceid:").map(str::to_string))
                .context("leaf PEM has no urn:cisco:sse:ztna:deviceid CN")?;
            let container = key_container_override
                .context("--key-container is required together with --leaf-cert")?
                .to_string();
            let provider = key_provider_override
                .map(str::to_string)
                .unwrap_or_else(|| {
                    open_cisco_zta::crypto::cng_sign::MS_PLATFORM_CRYPTO_PROVIDER.to_string()
                });
            (der, device_id, container, provider)
        }
        None => {
            #[cfg(windows)]
            {
                let id = open_cisco_zta::crypto::schannel_identity::locate_ztna_cng_identity(
                    device_id_filter,
                )
                .context(
                    "No official ZTNA certificate with a CNG private key found in \
                     LocalMachine\\MY — pass --leaf-cert + --key-container manually",
                )?;
                println!("  [auto] leaf device id : {}", id.device_id);
                println!("  [auto] CNG container  : {}", id.key_container);
                println!("  [auto] CNG provider   : {}", id.key_provider);
                let provider = key_provider_override
                    .map(str::to_string)
                    .unwrap_or(id.key_provider);
                let container = key_container_override
                    .map(str::to_string)
                    .unwrap_or(id.key_container);
                (id.leaf_der, id.device_id, container, provider)
            }
            #[cfg(not(windows))]
            {
                let _ = (device_id_filter, key_container_override, key_provider_override);
                anyhow::bail!(
                    "acme-renew auto-discovery requires Windows; pass --leaf-cert \
                     + --key-container manually on this platform"
                )
            }
        }
    };

    // --- x5c chain (leaf first) ------------------------------------------
    let mut x5c = vec![B64.encode(&leaf_der)];
    let intermediate_der = match intermediate_cert_override {
        Some(p) => {
            let pem = fs::read_to_string(p)
                .with_context(|| format!("missing cert PEM {:?}", p))?;
            let b64_body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            STANDARD
                .decode(b64_body.trim())
                .with_context(|| format!("bad base64 in {:?}", p))?
        }
        None => {
            #[cfg(windows)]
            {
                open_cisco_zta::crypto::schannel_identity::find_issuer_der(&leaf_der)
                    .context("Intermediate certificate lookup failed")?
            }
            #[cfg(not(windows))]
            {
                anyhow::bail!("--intermediate-cert is required on non-Windows")
            }
        }
    };
    x5c.push(B64.encode(&intermediate_der));
    println!("  x5c chain: leaf ({} B DER) + intermediate ({} B DER)", leaf_der.len(), intermediate_der.len());

    // --- SAN map from the leaf's URI SANs ---------------------------------
    let leaf_x = openssl::x509::X509::from_der(&leaf_der).context("leaf DER parse")?;
    let mut san_map = HashMap::new();
    if let Some(sans) = leaf_x.subject_alt_names() {
        for name in sans {
            if let Some(uri) = name.uri() {
                if let Some((k, v)) = uri.rsplit_once(':') {
                    if k.starts_with("urn:") && !v.is_empty() {
                        san_map.insert(k.to_string(), v.to_string());
                    }
                }
            }
        }
    }
    if san_map.is_empty() {
        anyhow::bail!("leaf certificate has no urn:* SAN URIs — cannot build ZtnaUriList");
    }
    println!("  SAN map ({} entries): {:?}", san_map.len(), {
        let mut keys: Vec<&String> = san_map.keys().collect();
        keys.sort();
        keys
    });

    // --- DPoP signer over the TPM key -------------------------------------
    let dpop = DpopSigner::from_cng_prov(&container, &provider)
        .with_context(|| format!("CNG key {container:?} unavailable (provider {provider:?})"))?;
    println!("  DPoP signer: CNG container {container:?} (official cert key)");

    // --- Enrollment id + ACME directory ------------------------------------
    let enrollment_id = enrollment_id_override
        .map(|s| s.to_string())
        .or_else(|| {
            fs::read_to_string(mgr.base_dir().join("dr_jwt.txt"))
                .ok()
                .and_then(|t| acme_enrollment_id_from_dr_jwt(&t))
        })
        .unwrap_or_else(|| device_id.clone());

    let mut acme_dir_url = "https://prod.acme.sse.cisco.com/acme/acme/directory".to_string();
    if let Ok(sso_jwt) = fs::read_to_string(mgr.base_dir().join("sso_jwt.txt")) {
        let b64 = sso_jwt.trim().trim_matches('"').split('.').nth(1).unwrap_or("");
        if let Ok(claims) = serde_json::from_slice::<serde_json::Value>(
            &B64.decode(b64).unwrap_or_default(),
        ) {
            if let Some(u) = claims["acme_dir_url"].as_str() {
                acme_dir_url = u.to_string();
            }
        }
    }
    println!("  Device: {} | enrollment: {} | ACME dir: {}", device_id, enrollment_id, acme_dir_url);

    let svc = EnrollmentService::new();
    svc.issue_certificate_renewal(
        &acme_dir_url,
        &device_id,
        &enrollment_id,
        &san_map,
        &dpop,
        &container,
        &x5c,
        &out_dir,
    )
    .await
    .context("ACME renewal failed")?;
    println!("  Renewed pair written to {:?}", out_dir);
    Ok(())
}

/// Cisco's ACME server binds orders to the `module_device_key` GUID from the
/// DR JWT (`x-zta-enrollment-id`), while the certificate CN/SANs use the
/// numeric ztna device id. Passing the numeric id yields rejectedIdentifier.
fn acme_enrollment_id_from_dr_jwt(jwt: &str) -> Option<String> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use base64::Engine as _;
    let b64 = jwt.trim().trim_matches('"').split('.').nth(1)?;
    let v: serde_json::Value = serde_json::from_slice(&B64.decode(b64).ok()?).ok()?;
    v["module_device_key"]
        .as_str()
        .and_then(|s| s.split("::").next())
        .map(|s| s.to_string())
}

async fn cmd_sync(mgr: &ConfigManager) -> Result<()> {
    let syncer = ConfigSync::new(ConfigManager::with_dir(mgr.base_dir()));
    match syncer.sync_once().await {
        Ok(SyncResult::NotModified { etag, interval }) => {
            println!("ConfigSync: 304 Not Modified. ETag: {}, interval: {:?} min", etag, interval);
            Ok(())
        }
        Ok(SyncResult::Updated { etag, interval, new_config }) => {
            println!(
                "ConfigSync: 200 OK! Updated config with {} resource configs. ETag: {}, interval: {:?} min",
                new_config.resource_configs.len(),
                etag,
                interval
            );
            Ok(())
        }
        Err(e) => {
            eprintln!("ConfigSync error: {:?}", e);
            Err(e)
        }
    }
}

async fn cmd_import_official(
    mgr: &ConfigManager,
    enrollment: Option<PathBuf>,
    config: Option<PathBuf>,
) -> Result<()> {
    println!("=== Import Official Cisco Secure Client Enrollment ===");
    println!("Config Directory: {:?}\n", mgr.base_dir());

    let outcome = open_cisco_zta::control::import_official::import(mgr, enrollment, config)?;

    println!("  Enrollment Source : {:?}", outcome.enrollment_source);
    if let Some(ref cp) = outcome.config_source {
        println!("  Config Source     : {:?} ({} resources)", cp, outcome.resource_count);
    } else {
        println!("  Config Source     : (none found; will fetch via ConfigSync)");
    }
    println!("  Organization ID   : {}", outcome.org_id);
    println!("  User ID           : {}", outcome.user_id);
    println!("  ZTNA Device ID    : {}", outcome.ztna_device_id);
    if let Some(ref fp) = outcome.cert_fingerprint {
        println!("  Cert Fingerprint  : {}", fp);
    }
    println!("  Identity Source   : Windows certificate store (TPM, Schannel)");

    println!("\n[OK] Imported. mTLS will use the official client's TPM-backed certificate.");
    println!("     No ACME enrollment is required. You can now run:");
    #[cfg(target_os = "windows")]
    println!("       open-cisco-zta.exe status | sync | run\n");
    #[cfg(not(target_os = "windows"))]
    println!("       open-cisco-zta status | sync | run\n");
    Ok(())
}

fn split_dns_target(tun_ip: Ipv4Addr) -> String {
    #[cfg(target_os = "windows")]
    {
        tun_ip.to_string()
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = tun_ip;
        "127.0.0.1".to_string()
    }
}

async fn wait_for_shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate())
            .context("Failed to register SIGTERM handler")?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                res.context("Failed waiting for Ctrl+C")?;
            }
            _ = sigterm.recv() => {
                tracing::info!("Received SIGTERM, initiating graceful shutdown...");
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await.context("Failed waiting for Ctrl+C")
    }
}

#[allow(clippy::too_many_arguments)]
async fn cmd_run(
    mgr: &ConfigManager,
    proxy_only: bool,
    socks_addr: SocketAddr,
    dns_addr: SocketAddr,
    upstream_dns: SocketAddr,
    tun_name: String,
    tun_ip: Ipv4Addr,
    os_profile: Option<OsProfile>,
    force: bool,
) -> Result<()> {
    open_cisco_zta::control::check_run_privileges(proxy_only)?;

    let enrollment = mgr.load_enrollment()
        .context("Could not load enrollment. Please check ~/.config/open-cisco-zta/enrollment.json")?;

    // When reusing the official client's Windows certificate-store (TPM)
    // identity, the official Cisco agent must remain running: it owns the
    // certificate and the Duo posture that keeps it valid. In that mode we
    // relax the concurrent-agent safety check automatically.
    let store_identity = enrollment.cert_source.as_deref() == Some("windows-store");
    open_cisco_zta::control::check_conflicting_cisco_agents(force || store_identity)?;
    if store_identity {
        tracing::info!(
            "Using official client's Windows certificate-store identity; \
             official Cisco agent is expected to stay active"
        );
    }

    let profile = os_profile.unwrap_or_else(|| {
        enrollment
            .os_profile
            .as_deref()
            .and_then(|p| p.parse::<OsProfile>().ok())
            .unwrap_or_default()
    });
    tracing::info!("Using active OS profile / posture: {:?}", profile);

    let ztna_config = match mgr.load_ztna_config() {
        Ok(cfg) => cfg,
        Err(load_err) => {
            tracing::info!(
                "Cached ztna_config.json not found ({:?}); performing initial ConfigSync...",
                load_err
            );
            let syncer = ConfigSync::with_os_profile(
                ConfigManager::with_dir(mgr.base_dir()),
                Some(profile),
            );
            if let Err(sync_err) = syncer.sync_once().await {
                tracing::warn!("Initial ConfigSync attempt failed: {:?}", sync_err);
            }
            mgr.load_ztna_config()
                .context("Could not load ztna_config. Please check ~/.config/open-cisco-zta/ztna_config.json")?
        }
    };

    let router = Arc::new(RouteMatcher::from_resource_configs(&ztna_config.resource_configs));
    let fake_pool = FakeIpPool::new();

    if let Some(latest) = open_cisco_zta::control::get_cached_update(mgr.base_dir()) {
        tracing::warn!(
            "A newer release of open-cisco-zta is available: v{} -> v{}. Visit https://github.com/{}/releases/latest",
            env!("CARGO_PKG_VERSION"),
            latest,
            open_cisco_zta::control::update_check::GITHUB_REPO
        );
    }

    // Spawn background SSO token watcher: any AUTHCODE_SSO_JWT cookie pasted
    // into proxy_auth_token_inbox.txt is exchanged (mTLS) and stored
    // automatically, so re-authentication after a 407 needs no manual command.
    spawn_auth_watch(mgr);

    // Spawn periodic 24-hour update checker task for long-running daemon
    let update_base_dir = mgr.base_dir().to_path_buf();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(tokio::time::Duration::from_secs(24 * 3600)).await;
            if let Some(latest) = open_cisco_zta::control::check_now(&update_base_dir).await {
                tracing::warn!(
                    "A new release of open-cisco-zta is available: v{} -> v{}. Visit https://github.com/{}/releases/latest",
                    env!("CARGO_PKG_VERSION"),
                    latest,
                    open_cisco_zta::control::update_check::GITHUB_REPO
                );
            }
        }
    });

    let tun_supported = cfg!(any(target_os = "linux", target_os = "windows"));
    let effective_proxy_only = proxy_only || !tun_supported;

    // Spawn periodic ConfigSync background task
    let mut current_interval_mins = enrollment
        .config_sync_interval
        .as_deref()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(10)
        .max(1);
    let sync_base_dir = mgr.base_dir().to_path_buf();
    let sync_router = Arc::clone(&router);
    let sync_tun_name = tun_name.clone();
    let sync_split_dns_ip = split_dns_target(tun_ip);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(
            current_interval_mins * 60,
        ));
        interval.tick().await; // first tick is immediate
        loop {
            interval.tick().await;
            let syncer = ConfigSync::with_os_profile(
                ConfigManager::with_dir(&sync_base_dir),
                Some(profile),
            );
            match syncer.sync_once().await {
                Ok(SyncResult::Updated {
                    etag,
                    interval: new_interval,
                    new_config,
                }) => {
                    tracing::info!(
                        "Periodic ConfigSync updated policy ({} resource configs, ETag: {})",
                        new_config.resource_configs.len(),
                        etag
                    );
                    sync_router.update_from_resource_configs(&new_config.resource_configs);
                    if !effective_proxy_only {
                        let route_mgr = SystemRouteManager::new(&sync_tun_name);
                        let _ = route_mgr.apply_routes(&sync_router.effective_included_cidrs());
                        let _ = route_mgr.configure_split_dns(
                            &sync_split_dns_ip,
                            &sync_router.pruned_search_domains(),
                        );
                    }
                    if let Some(new_mins) = new_interval {
                        let clamped_mins = (new_mins as u64).max(1);
                        if clamped_mins != current_interval_mins {
                            tracing::info!(
                                "Updating periodic ConfigSync interval from {} min to {} min",
                                current_interval_mins,
                                clamped_mins
                            );
                            current_interval_mins = clamped_mins;
                            interval = tokio::time::interval(std::time::Duration::from_secs(
                                current_interval_mins * 60,
                            ));
                            interval.tick().await;
                        }
                    }
                }
                Ok(SyncResult::NotModified {
                    etag,
                    interval: new_interval,
                }) => {
                    tracing::debug!("Periodic ConfigSync: 304 Not Modified (ETag: {})", etag);
                    if let Some(new_mins) = new_interval {
                        let clamped_mins = (new_mins as u64).max(1);
                        if clamped_mins != current_interval_mins {
                            current_interval_mins = clamped_mins;
                            interval = tokio::time::interval(std::time::Duration::from_secs(
                                current_interval_mins * 60,
                            ));
                            interval.tick().await;
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!("Periodic ConfigSync failed: {:?}", e);
                }
            }
        }
    });

    let proxy_host = url::Url::parse(&enrollment.config_sync_url)
        .ok()
        .and_then(|u| u.host_str().map(|s| s.to_string()))
        .unwrap_or_else(|| format!("proxy-{}.zpc.sse.cisco.com", enrollment.org_id));
    let proxy_port = 443;

    let cert_path = Some(mgr.cert_path());
    let key_path = Some(mgr.key_path());

    let mux = Arc::new(Http2MuxTransport::new(
        proxy_host,
        proxy_port,
        cert_path,
        key_path,
        store_identity,
        Some(Arc::new(open_cisco_zta::plugins::DefaultAcidexProvider::with_profile(profile))),
    ));

    // Periodic posture-cookie keepalive: refreshes the server-side device-online
    // session even when no user traffic flows (independent of the official agent).
    open_cisco_zta::dataplane::keepalive::spawn(Arc::clone(&mux), router.keepalive_authority());

    // Self-reported Duo SSE posture keepalive: re-posts the frozen, once-accepted
    // health payload with a fresh txid every ~5 min (replay window), signed by the
    // TPM device key via duosign.exe. Keeps device posture alive even when the
    // official Duo Desktop agent is stopped.
    open_cisco_zta::dataplane::posture_report::spawn(mgr.base_dir().to_path_buf(), &enrollment.org_id);

    // Start SOCKS5h server
    let socks_server = Socks5Server::new(socks_addr, Arc::clone(&router), Arc::clone(&mux));
    tokio::spawn(async move {
        if let Err(e) = socks_server.run().await {
            tracing::error!("SOCKS5 server terminated with error: {:?}", e);
        }
    });

    if !tun_supported && !proxy_only {
        println!("Note: Kernel TUN interface and system routes are currently supported on Linux and Windows.");
        println!("Automatically running in `--proxy-only` mode (SOCKS5h proxy).");
    }

    if effective_proxy_only {
        // In proxy-only mode, DNS runs on dns_addr (e.g. 127.0.0.1:1053)
        let dns_server = DnsServer::new(dns_addr, upstream_dns, Arc::clone(&router), fake_pool.clone());
        tokio::spawn(async move {
            if let Err(e) = dns_server.run().await {
                tracing::error!("DNS server error: {:?}", e);
            }
        });

        tracing::info!("Running in PROXY-ONLY mode on {}", socks_addr);
        println!("ZTNA SOCKS5h proxy running on socks5h://{}", socks_addr);
        println!("Press Ctrl+C to stop.");
        wait_for_shutdown_signal().await?;
        println!("\nShutting down.");
        return Ok(());
    }

    // Step 1: Create TUN Device first so the IP (100.64.0.1) is available to bind
    let netmask = Ipv4Addr::new(255, 255, 255, 0);
    let tun_dev = TunDevice::new(
        &tun_name,
        tun_ip,
        netmask,
        1400,
        Arc::clone(&router),
        fake_pool.clone(),
        Arc::clone(&mux),
        upstream_dns,
    );

    tun_dev.run().await
        .with_context(|| format!("Failed to create TUN interface '{}'. Ensure you run with 'sudo' (Linux) or as administrator with wintun.dll next to the executable (Windows).", tun_name))?;

    // Step 2: Start Fake-IP DNS servers
    // Primary on 127.0.0.1:53 for reliable systemd-resolved Split-DNS over loopback (no firewalld/rp_filter drops)
    let loopback_dns_addr = "127.0.0.1:53".parse::<SocketAddr>().unwrap();
    let dns_server_loopback = DnsServer::new(loopback_dns_addr, upstream_dns, Arc::clone(&router), fake_pool.clone());
    tokio::spawn(async move {
        if let Err(e) = dns_server_loopback.run().await {
            tracing::warn!("Failed to bind loopback DNS server on {}: {:?}", loopback_dns_addr, e);
        }
    });

    // Also bind on TUN IP (100.64.0.1:53)
    let primary_dns_addr = SocketAddr::new(IpAddr::V4(tun_ip), 53);
    let dns_server_primary = DnsServer::new(primary_dns_addr, upstream_dns, Arc::clone(&router), fake_pool.clone());
    // The TUN address may not be bindable right after the interface is created (Windows assigns it asynchronously).
    // run() returns once the sockets are bound, so wait here before routes and Split-DNS are configured.
    let mut last_err = None;
    for _ in 0..20 {
        match dns_server_primary.run().await {
            Ok(()) => {
                last_err = None;
                break;
            }
            Err(e) => {
                last_err = Some(e);
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
        }
    }
    if let Some(e) = last_err {
        tracing::warn!("Failed to bind DNS server on {}: {:?}", primary_dns_addr, e);
    }

    // Also run local DNS listener on 127.0.0.1:1053 for manual test queries
    let fallback_dns_addr = dns_addr;
    if fallback_dns_addr != primary_dns_addr && fallback_dns_addr != loopback_dns_addr {
        let dns_server_local = DnsServer::new(fallback_dns_addr, upstream_dns, Arc::clone(&router), fake_pool.clone());
        tokio::spawn(async move {
            let _ = dns_server_local.run().await;
        });
    }

    // Step 3: Apply system routing and Split-DNS in systemd-resolved
    let route_mgr = SystemRouteManager::new(&tun_name);
    let included_cidrs = router.effective_included_cidrs();
    let _ = route_mgr.apply_routes(&included_cidrs);

    let search_domains = router.pruned_search_domains();

    // Point systemd-resolved to 127.0.0.1 for instant, reliable resolution over loopback.
    // Windows NRPT rules need a routable resolver address, so use the TUN IP there.
    let split_dns_ip = split_dns_target(tun_ip);
    let _ = route_mgr.configure_split_dns(&split_dns_ip, &search_domains);

    println!("Open Cisco ZTNA All-in-One is active!");
    println!("  - Interface : {} ({})", tun_name, tun_ip);
    println!("  - DNS       : {}:53 (UDP/TCP) -> Split-DNS for {:?}", tun_ip, search_domains);
    println!("  - SOCKS5h   : socks5h://{}", socks_addr);
    println!("Press Ctrl+C to stop.");
    wait_for_shutdown_signal().await?;

    println!("\nShutting down. Cleaning up network routes...");
    let _ = route_mgr.cleanup();
    println!("Done.");

    Ok(())
}

async fn cmd_enroll(
    mgr: &ConfigManager,
    token_arg: Option<String>,
    token_file: Option<PathBuf>,
    os_profile: OsProfile,
    allow_root: bool,
) -> Result<()> {
    open_cisco_zta::control::check_enroll_privileges(allow_root)?;

    use open_cisco_zta::config::EnrollmentState;
    use open_cisco_zta::control::browser::AutoCookieCapture;
    use open_cisco_zta::control::enroll::EnrollmentService;
    use open_cisco_zta::crypto::dpop::DpopSigner;
    use std::io::{self, Write};
    use std::process::Command;
    use uuid::Uuid;

    println!("================================================================================");
    println!("                     Open Cisco ZTNA Client Enrollment                         ");
    println!("================================================================================\n");

    let svc = EnrollmentService::new();

    // Reuse the persisted device key so a re-run addresses the SAME server-side
    // device record (the `jkt` in the SSO URL must match that record). A brand
    // new key per run creates a new device entry every time and eventually gets
    // rejected by the deployments API.
    let key_dir = mgr.base_dir();
    let _ = fs::create_dir_all(&key_dir);
    let force_new = std::env::var("OPEN_CISCO_ZTA_FORCE_NEW_KEY").is_ok();
    let dpop = match fs::read_to_string(key_dir.join("dpop_key.pem")) {
        Ok(pem) if !force_new => {
            let s = DpopSigner::from_pem(&pem).context("Failed to load dpop_key.pem")?;
            println!("  [i] Reusing device key jkt={}", s.jkt());
            s
        }
        _ => {
            let s = DpopSigner::new_random();
            fs::write(key_dir.join("dpop_key.pem"), s.private_key_pem()?)?;
            println!("  [i] Generated new device key jkt={}", s.jkt());
            s
        }
    };

    println!("[1/4] Contacting Cisco Secure Access enrollment bootstrap endpoint...");
    let init = svc
        .bootstrap(&dpop)
        .await
        .context("Failed to initialize enrollment with Cisco Cloud")?;

    let sso_url = init
        .sso_begin_url
        .context("No SSO begin URL returned by Cisco")?;
    println!("\n[2/4] Browser Authentication Required");
    println!("--------------------------------------------------------------------------------");
    println!("Please authenticate with your corporate credentials at:");
    println!("\n  {}\n", sso_url);
    println!("--------------------------------------------------------------------------------");

    let raw_token = if let Some(tok) = token_arg {
        println!("Using SSO token provided via CLI flag.");
        tok
    } else if let Some(path) = token_file {
        println!(
            "[*] Waiting for SSO token file: {}",
            path.display()
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(600);
        loop {
            if let Ok(content) = std::fs::read_to_string(&path) {
                let trimmed = content.trim().trim_matches('"').to_string();
                if !trimmed.is_empty() {
                    println!("[+] Loaded SSO token from local file.");
                    break trimmed;
                }
            }
            if std::time::Instant::now() >= deadline {
                anyhow::bail!("Timed out waiting for SSO token file: {}", path.display());
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    } else if AutoCookieCapture::is_available() {
        println!("[*] Launching browser with automatic SSO token capture...");
        println!("[*] Complete your SSO login in the browser window that opens.\n");
        match AutoCookieCapture::capture(&sso_url).await {
            Ok(Some(tok)) => {
                println!("[+] Automatically captured 'elb-sso-jwt' from browser!");
                tok
            }
            _ => {
                println!("\nAutomatic capture could not detect cookie. Please paste token manually:");
                print!("Paste 'elb-sso-jwt' here: ");
                io::stdout().flush()?;
                let mut input = String::new();
                io::stdin().read_line(&mut input)?;
                input.trim().to_string()
            }
        }
    } else {
        #[cfg(target_os = "windows")]
        let _ = Command::new("cmd").args(["/C", "start", "", &sso_url]).spawn();
        #[cfg(not(target_os = "windows"))]
        let _ = Command::new("xdg-open").arg(&sso_url).spawn();

        println!("Instructions:");
        println!("  1. Complete SSO login in your browser.");
        println!("  2. Once the page displays \"You've successfully logged in...\", open DevTools (F12).");
        println!("  3. Go to Application / Storage -> Cookies (for enroll-ui.ztna.sse.cisco.com).");
        println!("  4. Copy the value of cookie: 'elb-sso-jwt'");
        print!("\nPaste the 'elb-sso-jwt' token here: ");
        io::stdout().flush()?;

        let mut input = String::new();
        io::stdin().read_line(&mut input)?;
        input.trim().to_string()
    };

    // Strip BOM / zero-width / whitespace artifacts (PowerShell UTF8 writes a
    // BOM, copy-paste adds stray chars). A leading U+FEFF makes the whole
    // Authorization header invalid and the deployments API answers a generic
    // `403 Access Forbidden`.
    let raw_token: String = raw_token
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
        .collect();

    if raw_token.is_empty() {
        anyhow::bail!("SSO token cannot be empty!");
    }

    println!("\n[3/4] Decoding SSO Token and Registering Device...");
    let claims = EnrollmentService::parse_sso_jwt(&raw_token)?;
    let raw_sub = claims.sub.clone().unwrap_or_else(|| "default_org".to_string());
    let org_id = if let Some(stripped) = raw_sub.strip_prefix("org/") {
        stripped.split('/').next().unwrap_or(&raw_sub).to_string()
    } else {
        raw_sub
    };
    let username = claims.username.clone().unwrap_or_else(|| "user".to_string());
    let dev_reg_url = claims.dev_reg_url.clone().unwrap_or_else(|| {
        "https://devices.api.umbrella.com/deployments/v2/ztna".to_string()
    });
    let config_sync_url = claims.config_sync_url.clone().unwrap_or_else(|| {
        format!(
            "https://proxy-{}.zpc.sse.cisco.com/.well-known/zta-config/cisco/v2",
            org_id
        )
    });

    println!("  Organization ID : {}", org_id);
    println!("  User Email      : {}", username);
    println!("  Device Reg URL  : {}", dev_reg_url);
    println!("  Config Sync URL : {}", config_sync_url);
    println!("  OS Profile      : {}", os_profile);

    let client_gen_id = Uuid::new_v4().to_string();
    let (dr_jwt, dev_reg_device_id) = svc
        .register_device(&dev_reg_url, &raw_token, &dpop, &client_gen_id)
        .await
        .context("Failed to complete device registration with Cisco Umbrella API")?;
    println!("  Device Registration: OK");

    // Persist credentials so dhaEnrollInit can be re-run offline (txid experiments).
    let dir = mgr.base_dir();
    fs::write(dir.join("sso_jwt.txt"), &raw_token)?;
    fs::write(dir.join("dr_jwt.txt"), &dr_jwt)?;
    let acme_enrollment_id_pre = acme_enrollment_id_from_dr_jwt(&dr_jwt).unwrap_or_default();
    let acme_auth_dr = dr_jwt.clone();
    fs::write(dir.join("dpop_key.pem"), dpop.private_key_pem()?)?;
    println!("  Saved SSO/DR/DPoP credentials to {:?}", dir);

    // The enrollment GUID from the DR JWT module_device_key — this is the
    // identity the ACME server binds authorizations to (x-zta-enrollment-id).
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use base64::Engine as _;
    let enrollment_id_guid: String = {
        let b64 = dr_jwt.split('.').nth(1).unwrap_or("");
        let v: serde_json::Value =
            serde_json::from_slice(&B64.decode(b64).unwrap_or_default()).unwrap_or_default();
        v["module_device_key"]
            .as_str()
            .and_then(|s| s.split("::").next())
            .unwrap_or(&dev_reg_device_id)
            .to_string()
    };

    let (auth_jwt, device_id, user_id, duo_device_id, dha_base_url, san_map, auth_dpop) =
        if let Some(ref dha_reg_url) = claims.dha_reg_url {
            println!("  DHA Registration URL : {}", dha_reg_url);
            let (dha_jwt, dha_claims, dha_dpop) = svc
                .register_dha(dha_reg_url, &raw_token, &dr_jwt, &dpop, os_profile)
                .await
                .context("Failed to complete DHA posture registration with Cisco Cloud")?;

            let ztna_dev_id = dha_claims
                .ztna_device_id
                .clone()
                .unwrap_or_else(|| dev_reg_device_id.clone());
            let uid = dha_claims
                .user_id
                .clone()
                .or_else(|| claims.user_id.clone())
                .unwrap_or_else(|| username.clone());
            println!("  DHA Registration   : OK (ZTNA Device ID: {})", ztna_dev_id);

            // Persist the DHA init JWT for offline experiments (injection txid etc.)
            let init_jwt_path = mgr.base_dir().join("init_jwt.txt");
            fs::write(&init_jwt_path, &dha_jwt)?;
            // The enrollInit-registered key (used for the Duo registration
            // payload signature and the ACME challenge proof).
            fs::write(mgr.base_dir().join("dha_dpop_key.pem"), dha_dpop.private_key_pem()?)?;

            // Duo-side device registration — required before dhaEnrollDone,
            // otherwise the server returns 500 "404 response from DUO".
            // Our own registration/complete is best-effort: the official
            // client (triggered via DHA.SSE.Register injection) also
            // registers the device, so a failure here is not fatal.
            let dha_base = dha_claims.dha_base_url.clone().unwrap_or_default();
            let reg_sig_key = std::env::var("ZTA_REG_SIG_KEY")
                .unwrap_or_else(|_| "zta-forged-enroll-01".to_string());
            // Signature key for registration_signature: the server stores the
            // dha_enroll_pubkey PEM we sent in enrollInit and verifies the
            // registration_signature against THAT key (= the persisted
            // dha_dpop_key.pem, mode "dha"). Default to "dha"; the legacy
            // enroll-key mode is "ksp".
            let reg_sig_mode = std::env::var("ZTA_REG_SIG_MODE").unwrap_or_else(|_| "dha".to_string());
            match svc
                .register_duo_device(&org_id, &dha_jwt, &dha_base, mgr.base_dir(), &reg_sig_mode, &reg_sig_key)
                .await
            {
                Ok(_) => println!("  Duo Device Registration: OK (direct)"),
                Err(e) => {
                    println!(
                        "  Duo Device Registration (direct): failed — {:#}. Continuing; the\n  official client registration (DHA.SSE.Register injection) may cover it.",
                        e
                    );
                }
            }

            // Exchange the init JWT (enroll.done:write scope) for the real
            // DHA_ENROLL_DONE_JWT (cert.enroll:write scope) via dhaEnrollDone.
            use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
            use base64::Engine as _;
            let done_host = dha_reg_url
                .trim()
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .split('/')
                .next()
                .unwrap_or("")
                .to_string();
            let done_url = format!("https://{}/dhaEnrollDone", done_host);
            let enrollment_id = {
                let b64 = dr_jwt.split('.').nth(1).unwrap_or("");
                let v: serde_json::Value =
                    serde_json::from_slice(&B64.decode(b64).unwrap_or_default())
                        .unwrap_or_default();
                v["module_device_key"]
                    .as_str()
                    .and_then(|s| s.split("::").next())
                    .unwrap_or("")
                    .to_string()
            };
            let done_jwt = match svc
                .complete_dha_done(
                    &done_url,
                    &raw_token,
                    &dr_jwt,
                    &dha_jwt,
                    &dpop,
                    &enrollment_id,
                )
                .await
            {
                Ok(j) => j,
                Err(e) => {
                    let b64 = dha_jwt.split('.').nth(1).unwrap_or("");
                    let v: serde_json::Value =
                        serde_json::from_slice(&B64.decode(b64).unwrap_or_default())
                            .unwrap_or_default();
                    let scope_ok = v["scope"]
                        .as_str()
                        .map(|s| s.contains("cert.enroll"))
                        .unwrap_or(false);
                    if v["authz_done"].as_bool().unwrap_or(false) || scope_ok {
                        println!(
                            "  DHA Enrollment Done : reusing done JWT issued by enroll ({:#})",
                            e
                        );
                        dha_jwt.clone()
                    } else {
                        return Err(e).context("Failed to complete DHA enrollment (dhaEnrollDone)");
                    }
                }
            };
            fs::write(mgr.base_dir().join("done_jwt.txt"), &done_jwt)?;
            println!("  DHA Enrollment Done : OK (done-jwt saved, exp 1h)");

            let done_claims: serde_json::Value = {
                let b64 = done_jwt.split('.').nth(1).unwrap_or("");
                serde_json::from_slice(&B64.decode(b64).unwrap_or_default()).unwrap_or_default()
            };

            // The done JWT identifiers map is the authoritative source for the
            // ACME ZtnaUriList SANs; fall back to locally derived values.
            let mut map = std::collections::HashMap::new();
            if let Some(idents) = done_claims["identifiers"].as_object() {
                for (k, v) in idents {
                    if let Some(s) = v.as_str() {
                        map.insert(k.clone(), s.to_string());
                    }
                }
            }
            map.entry("urn:cisco:sse:dhaid".to_string())
                .or_insert_with(|| {
                    dha_claims
                        .duo_device_id
                        .clone()
                        .or_else(|| claims.duo_device_id.clone())
                        .unwrap_or_else(|| "nil".to_string())
                });
            map.entry("urn:cisco:sse:orgid".to_string())
                .or_insert_with(|| org_id.clone());
            map.entry("urn:cisco:sse:userid".to_string())
                .or_insert_with(|| uid.clone());
            map.entry("urn:cisco:sse:username".to_string())
                .or_insert_with(|| username.clone());
            map.entry("urn:cisco:sse:ztna:deviceid".to_string())
                .or_insert_with(|| ztna_dev_id.clone());
            if let Some(orig) = dha_claims.origin_id.as_ref().or(claims.origin_id.as_ref()) {
                map.entry("urn:cisco:sse:ztna:originid".to_string())
                    .or_insert_with(|| orig.clone());
            }
            if let Ok(v) = std::env::var("OCZ_SAN_DHAID") {
                map.insert("urn:cisco:sse:dhaid".to_string(), v);
            }

            (
                done_jwt,
                ztna_dev_id,
                uid,
                dha_claims.duo_device_id,
                dha_claims.dha_base_url,
                map,
                dha_dpop,
            )
        } else {
            let uid = claims.user_id.clone().unwrap_or_else(|| username.clone());
            let mut map = std::collections::HashMap::new();
            map.insert("urn:cisco:sse:dhaid".to_string(), "nil".to_string());
            map.insert("urn:cisco:sse:orgid".to_string(), org_id.clone());
            map.insert("urn:cisco:sse:userid".to_string(), uid.clone());
            map.insert("urn:cisco:sse:username".to_string(), username.clone());
            map.insert(
                "urn:cisco:sse:ztna:deviceid".to_string(),
                dev_reg_device_id.clone(),
            );
            if let Some(ref orig) = claims.origin_id {
                map.insert("urn:cisco:sse:ztna:originid".to_string(), orig.clone());
            }
            for (k, v) in &claims.identifiers {
                map.entry(k.clone()).or_insert_with(|| v.clone());
            }
            (dr_jwt, dev_reg_device_id, uid, None, None, map, dpop.clone())
        };

    // The enrollment GUID from the DR JWT module_device_key — this is the
    // identity the ACME server binds authorizations to (x-zta-enrollment-id).
    let acme_dir_url = claims
        .acme_dir_url
        .as_deref()
        .unwrap_or("https://prod.acme.sse.cisco.com/acme/acme/directory");

    // Save enrollment.json
    let enrollment = EnrollmentState {
        org_id: org_id.clone(),
        duo_device_id,
        ztna_device_id: device_id.clone(),
        dha_base_url,
        user_id: user_id.clone(),
        label: Some(format!("SSE enrollment by user {}", username)),
        enrollment_type: Some("CiscoSecureAccess".to_string()),
        local_uid: None,
        enrollment_time: None,
        config_sync_url: config_sync_url.clone(),
        config_etag: None,
        config_hash: None,
        config_sync_interval: Some("10".to_string()),
        last_config_sync_success_time: None,
        choice_id: Some("cisco-secure-access/default".to_string()),
        certificate_expiration_time: None,
        certificate_state: Some("Ok".to_string()),
        client_cert_file: Some(mgr.cert_path().to_string_lossy().to_string()),
        client_key_file: Some(mgr.key_path().to_string_lossy().to_string()),
        acme_dir_url: Some(acme_dir_url.to_string()),
        client_cert_alias: None,
        os_profile: Some(os_profile.to_string()),
        cert_source: Some("pem".to_string()),
    };
    mgr.save_enrollment(&enrollment)?;
    println!("  Saved enrollment info to {:?}", mgr.enrollment_path());

    println!("\n[4/4] Setting up Client Credentials & Initial Sync...");

    let acme_enrollment_id = if acme_enrollment_id_pre.is_empty() {
        device_id.clone()
    } else {
        acme_enrollment_id_pre.clone()
    };
    println!("  ACME enrollment id: {}", acme_enrollment_id);
    let mut san_map = san_map;
    if let Ok(path) = std::env::var("OCZ_SAN_MAP_FILE") {
        let js = std::fs::read_to_string(&path)?;
        let v: serde_json::Value = serde_json::from_str(&js)?;
        if let Some(obj) = v.as_object() {
            san_map.clear();
            for (k, val) in obj {
                if let Some(sv) = val.as_str() {
                    san_map.insert(k.clone(), sv.to_string());
                }
            }
            println!("  SAN map override from {} ({} entries)", path, san_map.len());
        }
    }
    let acme_auth_jwt = match std::env::var("OCZ_ACME_AUTH").as_deref() {
        Ok("dr") => acme_auth_dr.clone(),
        Ok("sso") => raw_token.clone(),
        _ => auth_jwt.clone(),
    };
    svc.issue_certificate(
        acme_dir_url,
        &device_id,
        &acme_enrollment_id,
        &san_map,
        &acme_auth_jwt,
        &auth_dpop,
        mgr.base_dir(),
    )
    .await
    .context("Failed to issue genuine client mTLS certificate via Cisco ACME")?;

    println!("\n[*] Performing initial configuration sync with Cisco Cloud...");
    if let Err(e) = cmd_sync(mgr).await {
        tracing::warn!("Initial configuration sync returned note: {:?}", e);
    }

    println!("\n================================================================================");
    println!("                      Enrollment Successfully Configured!                       ");
    println!("================================================================================");
    println!("Configuration directory: {:?}", mgr.base_dir());
    println!("You can now run:");
    #[cfg(target_os = "windows")]
    println!("  open-cisco-zta.exe run\n");
    #[cfg(not(target_os = "windows"))]
    println!("  sudo open-cisco-zta run\n");

    Ok(())
}

/// Re-run dhaEnrollInit with persisted credentials. If `pubkey` is given, its
/// PEM public key is sent as the `dha_enroll_pubkey` body field so the server
/// binds the registration payload to that key (used for CNG-container signing).
async fn cmd_dha_init(mgr: &ConfigManager, pubkey: Option<&std::path::Path>) -> Result<()> {
    use open_cisco_zta::control::enroll::EnrollmentService;
    use open_cisco_zta::crypto::dpop::DpopSigner;
    use open_cisco_zta::plugins::OsProfile;

    let dir = mgr.base_dir();
    let sso_jwt = fs::read_to_string(dir.join("sso_jwt.txt"))
        .context("Missing sso_jwt.txt: run `enroll` first")?
        .trim()
        .trim_matches('"')
        .to_string();
    let dr_jwt = fs::read_to_string(dir.join("dr_jwt.txt"))
        .context("Missing dr_jwt.txt: run `enroll` first")?
        .trim()
        .trim_matches('"')
        .to_string();
    let dpop_pem = fs::read_to_string(dir.join("dpop_key.pem"))
        .context("Missing dpop_key.pem: run `enroll` first")?;
    let dpop = DpopSigner::from_pem(&dpop_pem)?;

    let override_pem = match pubkey {
        Some(p) => Some(fs::read_to_string(p).with_context(|| format!("Failed to read {}", p.display()))?),
        None => None,
    };

    let dha_reg_url = "https://enroll.ztna.sse.cisco.com/dhaEnrollInit";
    let svc = EnrollmentService::new();
    let (dha_jwt, dha_claims, dha_dpop) = svc
        .register_dha_with_pubkey(
            dha_reg_url,
            &sso_jwt,
            &dr_jwt,
            &dpop,
            OsProfile::Windows,
            override_pem.as_deref(),
        )
        .await
        .context("dhaEnrollInit failed")?;

    // Without a pubkey override the random dha_dpop key is the one registered
    // as dha_enroll_pubkey — persist it for dha-register's payload signature.
    if override_pem.is_none() {
        fs::write(dir.join("dha_dpop_key.pem"), dha_dpop.private_key_pem()?)?;
    }

    let init_jwt_path = dir.join("init_jwt.txt");
    fs::write(&init_jwt_path, &dha_jwt)?;
    println!("  dhaEnrollInit OK (ZTNA Device ID: {})",
        dha_claims.ztna_device_id.as_deref().unwrap_or("?"));
    println!("  Init JWT saved to {:?}", init_jwt_path);
    Ok(())
}

/// Duo-side device registration (registration/complete) using the persisted
/// init JWT. This creates the Duo device identity that dhaEnrollDone requires.
async fn cmd_dha_register(mgr: &ConfigManager, reg_sig_mode: &str, reg_sig_key: &str) -> Result<()> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use open_cisco_zta::control::enroll::EnrollmentService;

    let dir = mgr.base_dir();
    let init_jwt = fs::read_to_string(dir.join("init_jwt.txt"))
        .context("Missing init_jwt.txt: run `enroll` or `dha-init` first")?
        .trim()
        .trim_matches('"')
        .to_string();
    let org_id = {
        let enr = fs::read_to_string(dir.join("enrollment.json"))
            .context("Missing enrollment.json")?;
        let v: serde_json::Value = serde_json::from_str(&enr)?;
        v["org_id"].as_str().context("org_id missing").map(String::from)?
    };
    let dha_base_url = {
        let b64 = init_jwt.split('.').nth(1).context("Malformed init JWT")?;
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(b64).context("Bad init JWT b64")?)?;
        claims["dha_base_url"]
            .as_str()
            .context("Missing dha_base_url claim")
            .map(String::from)?
    };

    let svc = EnrollmentService::new();
    let resp = svc
        .register_duo_device(&org_id, &init_jwt, &dha_base_url, dir, reg_sig_mode, reg_sig_key)
        .await
        .context("Duo device registration failed")?;
    println!("  registration/complete OK");
    if !resp.is_empty() {
        println!("  response body: {}", resp.chars().take(400).collect::<String>());
    }
    Ok(())
}

/// Send the DHA enrollment completion notification (POST dhaEnrollDone) with a
/// DPoP proof carrying the custom `dha_enroll_ath` claim (SHA-256 of the init JWT).
async fn cmd_dha_done(
    mgr: &ConfigManager,
    jwt_path: Option<&std::path::Path>,
    url_path: &str,
    body_kind: &str,
    url_override: Option<&str>,
    htu_override: Option<&str>,
    ath_kind: &str,
    include_elbdr: bool,
    enrollment_id_override: Option<&str>,
    auth_kind: &str,
    reg_sig_key: Option<&str>,
) -> Result<()> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use open_cisco_zta::crypto::dpop::DpopSigner;

    let dir = mgr.base_dir();
    let sso_jwt = fs::read_to_string(dir.join("sso_jwt.txt"))
        .context("Missing sso_jwt.txt: run `enroll` first")?
        .trim()
        .trim_matches('"')
        .to_string();
    let dr_jwt = fs::read_to_string(dir.join("dr_jwt.txt"))
        .context("Missing dr_jwt.txt: run `enroll` first")?
        .trim()
        .trim_matches('"')
        .to_string();
    // Notification variant: DPoP proof signed by the CNG DHA enrollment key
    // (its jkt is the done-jwt dha_pub_key_hash). Default stays the bootstrap
    // DPoP PEM (DHARegistration variant).
    let dpop = if let Ok(pem_path) = std::env::var("OPEN_CISCO_ZTA_DPOP_PEM") {
        let pem = fs::read_to_string(&pem_path)
            .with_context(|| format!("read {pem_path}"))?;
        println!("  DPoP signer: PEM {} (override)", pem_path);
        DpopSigner::from_pem(&pem)?
    } else if let Some(key) = reg_sig_key {
        println!("  DPoP signer: CNG KSP key {key:?} (notification variant)");
        DpopSigner::from_cng(key)?
    } else {
        let dpop_pem = fs::read_to_string(dir.join("dpop_key.pem"))
            .context("Missing dpop_key.pem: run `enroll` first")?;
        DpopSigner::from_pem(&dpop_pem)?
    };

    let default_jwt = dir.join("init_jwt.txt");
    let jwt_file = jwt_path.unwrap_or(default_jwt.as_path());
    let init_jwt = fs::read_to_string(jwt_file)
        .with_context(|| format!("Failed to read {}", jwt_file.display()))?
        .trim()
        .trim_matches('"')
        .to_string();

    // dha_base_url claim from the init JWT
    let claims_b64 = init_jwt
        .split('.')
        .nth(1)
        .context("Malformed init JWT")?;
    let claims_json = URL_SAFE_NO_PAD
        .decode(claims_b64)
        .context("Malformed init JWT claims")?;
    let claims: serde_json::Value = serde_json::from_slice(&claims_json)?;
    let base = claims["dha_base_url"]
        .as_str()
        .context("Missing dha_base_url claim")?
        .to_string();
    let txid = claims["duo_enrollment_token"]
        .as_str()
        .unwrap_or("")
        .to_string();
    println!("  dha_base_url : {}", base);
    println!("  txid         : {}", txid);

    let url = match url_override {
        Some(u) => u.to_string(),
        None => {
            // Prefer the dha_reg_url origin from the SSO JWT (WAF-allowed host);
            // fall back to the dha_base_url claim host.
            let reg_origin = fs::read_to_string(dir.join("sso_jwt.txt"))
                .ok()
                .and_then(|t| {
                    let t = t.trim().trim_matches('"');
                    let p = t.split('.').nth(1)?;
                    let c: serde_json::Value =
                        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).ok()?).ok()?;
                    let u = c["dha_reg_url"].as_str()?;
                    let rest = u
                        .strip_prefix("https://")
                        .or_else(|| u.strip_prefix("http://"))
                        .unwrap_or(u);
                    let host = rest.split('/').next()?;
                    if host.is_empty() {
                        None
                    } else {
                        Some(format!("https://{}", host))
                    }
                });
            match reg_origin {
                Some(o) => format!("{}/{}", o.trim_end_matches('/'), url_path.trim_start_matches('/')),
                None => format!(
                    "https://{}/{}",
                    base.trim_end_matches('/'),
                    url_path.trim_start_matches('/')
                ),
            }
        }
    };

    let body: Vec<u8> = match body_kind {
        "jwt" => init_jwt.clone().into_bytes(),
        "txid" => txid.clone().into_bytes(),
        _ => Vec::new(),
    };

    // dha_enroll_ath candidate source. Official: this+0x458 is filled from the
    // DHA-enroll-done response (the done-jwt), NOT the init JWT. Standard DPoP
    // ath = SHA256(access token) where the access token is the done-jwt.
    let done_jwt_text = fs::read_to_string(dir.join("dha_done_response.txt"))
        .ok()
        .map(|s| s.trim().trim_matches('"').to_string())
        .filter(|s| s.starts_with("eyJ") || s.contains("."));
    let done_hash_claims: serde_json::Value = done_jwt_text
        .as_ref()
        .and_then(|t| t.split('.').nth(1))
        .and_then(|p| URL_SAFE_NO_PAD.decode(p).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(serde_json::Value::Null);
    let (ath_input, ath_raw) = match ath_kind {
        "raw" => (init_jwt.clone(), true),
        "done" => (done_jwt_text.clone().unwrap_or_else(|| init_jwt.clone()), false),
        "done-raw" => (done_jwt_text.clone().unwrap_or_else(|| init_jwt.clone()), true),
        "dha-hash" => (
            done_hash_claims["dha_pub_key_hash"].as_str().unwrap_or("").to_string(),
            true,
        ),
        "enroll-hash" => (
            done_hash_claims["enroll_pub_key_hash"].as_str().unwrap_or("").to_string(),
            true,
        ),
        // Official dha_enroll_ath = SHA256(this+0x458), where +0x458 is the
        // posture client's result from processing the DHA enrollment command.
        // The command's direct input is duo_enrollment_token (txid) - never
        // tested in the earlier JWT-only ath matrix.
        "txid" => (txid.clone(), false),
        "txid-raw" => (txid.clone(), true),
        // Experiment escape hatch: hash an arbitrary string (e.g. the posture
        // response body, "OK", the attestation report) as dha_enroll_ath.
        _ => {
            if let Ok(v) = std::env::var("OPEN_CISCO_ZTA_ATH_INPUT") {
                (v, false)
            } else if let Ok(p) = std::env::var("OPEN_CISCO_ZTA_ATH_FILE") {
                (fs::read_to_string(p).unwrap_or_default(), false)
            } else {
                (init_jwt.clone(), false)
            }
        }
    };
    let proof = dpop.generate_dha_done_proof(
        "POST",
        &url,
        &sso_jwt,
        &dr_jwt,
        &ath_input,
        ath_raw,
        include_elbdr,
        htu_override,
    )?;
    let bearer = match auth_kind {
        "init" => init_jwt.clone(),
        "dr" => dr_jwt.clone(),
        // Notification variant per official client (0x543589): Authorization
        // carries "DPOP " + the DPoP proof itself (jwk = DHA enrollment key,
        // htu + dha_enroll_ath claims), NOT a bearer JWT.
        "proof" => proof.clone(),
        // The freshly minted dha-enroll-done-jwt as DPOP bearer.
        "done" => fs::read_to_string(dir.join("dha_done_response.txt"))
            .context("Missing dha_done_response.txt (run dha-done first)")?
            .trim()
            .trim_matches('"')
            .to_string(),
        _ => sso_jwt.clone(),
    };
    let auth_header = format!("DPOP {}", bearer);

    // enrollment id candidate: UUID part of module_device_key claim (dr jwt)
    let enrollment_id = match enrollment_id_override {
        Some(s) => s.to_string(),
        None => {
            let dr_b64 = dr_jwt.split('.').nth(1).unwrap_or("");
            let v: serde_json::Value = serde_json::from_slice(
                &URL_SAFE_NO_PAD.decode(dr_b64).unwrap_or_default(),
            )
            .unwrap_or_default();
            v["module_device_key"]
                .as_str()
                .and_then(|s| s.split("::").next())
                .unwrap_or("")
                .to_string()
        }
    };

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()?;
    let mut req = client
        .post(&url)
        .header(reqwest::header::AUTHORIZATION, &auth_header)
        .header("Dpop", &proof)
        .header("x-zta-enrollment-id", &enrollment_id);
    if !body.is_empty() {
        req = req.header(reqwest::header::CONTENT_TYPE, "application/jwt");
    }
    let resp = req
        .body(body)
        .send()
        .await
        .context("dhaEnrollDone request failed")?;

    let status = resp.status();
    println!("  enrollment-id: {}", enrollment_id);
    println!("  status       : {}", status);
    for (k, v) in resp.headers().iter() {
        println!("  {} : {}", k, v.to_str().unwrap_or(""));
    }
    let text = resp.text().await?;
    println!("  body         : {}...", &text.chars().take(600).collect::<String>());
    let _ = fs::write(dir.join("dha_done_response.txt"), &text);
    if status.is_success() {
        println!("  dhaEnrollDone OK");
    } else {
        anyhow::bail!("dhaEnrollDone rejected with HTTP {}", status);
    }
    Ok(())
}

/// Resolve a pasted SSO callback cookie (or a plain session token) into the
/// final session token and persist it to `proxy_auth_token`.
///
/// The callback cookie is an alg=none JWT whose payload carries
/// `authorization_code`; that code must be exchanged at the challenge's
/// tokenurl using the TPM device certificate (mTLS). A plain session token
/// (already a 3-segment JWT without `authorization_code`) is stored as-is.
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
            let access = proxy_auth::exchange_auth_code(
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
            tracing::info!("[+] Exchange succeeded, session token ({} chars)", access.len());
            access
        } else {
            token
        }
    } else {
        token
    };

    let segments = effective.split('.').count();
    if segments < 2 {
        anyhow::bail!(
            "Token does not look like a JWT ({} chars, {} segments)",
            effective.len(),
            segments
        );
    }
    let path = dir.join(proxy_auth::TOKEN_FILE);
    std::fs::write(&path, format!("{}\n", effective))?;
    // Immediately make the running client pick it up.
    proxy_auth::reload_from_disk();
    Ok(effective)
}

/// Background task: poll an "inbox" file for pasted AUTHCODE_SSO_JWT cookies.
/// When a fresh cookie appears, exchange it (mTLS) and store the session token,
/// then archive the inbox file so it is not processed twice. This removes the
/// need to manually run `auth` on every 407.
fn spawn_auth_watch(mgr: &ConfigManager) {
    let dir = mgr.base_dir().to_path_buf();
    let inbox = dir.join("proxy_auth_token_inbox.txt");
    let last_sig = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(3));
        loop {
            interval.tick().await;
            let Ok(raw) = std::fs::read_to_string(&inbox) else { continue };
            let content = raw.trim();
            if content.is_empty() {
                continue;
            }
            let sig = {
                use std::hash::{Hash, Hasher};
                let mut h = std::collections::hash_map::DefaultHasher::new();
                content.hash(&mut h);
                format!("{:016x}:{}", h.finish(), content.len())
            };
            if *last_sig.lock().unwrap() == sig {
                continue;
            }
            tracing::info!("auth-watch: new SSO cookie in inbox ({} chars), exchanging...", content.len());
            let mgr = ConfigManager::with_dir(dir.clone());
            match exchange_cookie_and_store(&mgr, content).await {
                Ok(token) => {
                    tracing::info!(
                        "auth-watch: token refreshed ({} chars), proxy SSO will use it on next request",
                        token.len()
                    );
                    let stamp = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let archived = dir.join(format!("proxy_auth_token_inbox.txt.done-{stamp}"));
                    let _ = std::fs::rename(&inbox, &archived);
                    *last_sig.lock().unwrap() = String::new();
                }
                Err(e) => {
                    tracing::warn!("auth-watch: exchange failed, will retry: {:#}", e);
                    *last_sig.lock().unwrap() = sig;
                }
            }
        }
    });
}

async fn cmd_auth(mgr: &ConfigManager, token_file: Option<PathBuf>) -> Result<()> {
    use std::io::{self, Write as _};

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

async fn cmd_tpm_create_key(
    out_dir: PathBuf,
    suffix: Option<String>,
    force: bool,
    sign_test: bool,
) -> Result<()> {
    use open_cisco_zta::crypto::tpm_sign;

    let suffix = suffix.unwrap_or_else(|| {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        secs.to_string()
    });
    let priv_path = out_dir.join(format!("privatekey-{}", suffix));
    let pub_path = out_dir.join(format!("publickey-{}", suffix));
    if !force && (priv_path.exists() || pub_path.exists()) {
        anyhow::bail!(
            "Refusing to overwrite {} / {} (pass --force)",
            priv_path.display(),
            pub_path.display()
        );
    }

    let (priv_blob, pub_blob) =
        tpm_sign::create_signing_key().context("failed to create TPM signing key")?;

    fs::create_dir_all(&out_dir)
        .with_context(|| format!("failed to create {}", out_dir.display()))?;
    fs::write(&priv_path, &priv_blob)
        .with_context(|| format!("failed to write {}", priv_path.display()))?;
    fs::write(&pub_path, &pub_blob)
        .with_context(|| format!("failed to write {}", pub_path.display()))?;

    println!("[+] Created TPM-resident ECDSA P-256 key under the Duo storage primary");
    println!(
        "    private: {} ({} bytes, TPM2B_PRIVATE)",
        priv_path.display(),
        priv_blob.len()
    );
    println!(
        "    public : {} ({} bytes, TPMT_PUBLIC)",
        pub_path.display(),
        pub_blob.len()
    );

    if sign_test {
        let sig = tpm_sign::tpm_sign(&priv_blob, &pub_blob, b"open-cisco-zta tpm self-test")
            .context("TPM self-test signing failed")?;
        println!("[+] Self-test signature OK ({} bytes DER)", sig.len());
    }

    println!("    Note: DHA-accepted; Cisco ACME still decides separately whether to issue a");
    println!("    certificate, and a device that never enrolled officially is normally rejected.");
    Ok(())
}

async fn cmd_reauth(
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

    #[cfg(target_os = "windows")]
    {
        use open_cisco_zta::control::cdp;

        let dir = mgr.base_dir().to_path_buf();
        let url_path = dir.join(proxy_auth::REAUTH_URL_FILE);
        let url = match std::fs::read_to_string(&url_path) {
            Ok(u) if !u.trim().is_empty() => u.trim().to_string(),
            _ => anyhow::bail!(
                "No 407 challenge recorded yet at {}. Trigger one through the proxy, or run `reauth --no-browser`.",
                url_path.display()
            ),
        };

        println!("Opening a dedicated browser profile for Cisco SSO...");
        println!("Complete the login in that window; the cookie is captured automatically.");
        let mut session = cdp::BrowserSession::launch(&url)?;
        let captured = session
            .wait_for_cookie(
                cdp::DEFAULT_COOKIE,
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
                return Ok(());
            }
            Ok(None) => eprintln!(
                "WARN: timed out after {timeout}s waiting for {}; falling back to manual paste.",
                cdp::DEFAULT_COOKIE
            ),
            Err(e) => eprintln!("WARN: browser capture failed ({e:#}); falling back to manual paste."),
        }
        tracing::debug!("browser profile kept at {}", profile.display());
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = timeout;
        eprintln!("Automatic browser capture is Windows-only; falling back to manual paste.");
    }

    cmd_auth(mgr, None).await
}

