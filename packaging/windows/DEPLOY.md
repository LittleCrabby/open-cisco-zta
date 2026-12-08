# Deployment guide (Windows, Rust-native provisioning)

This directory is produced by `scripts/windows/build.ps1`. It can be copied as a
whole to a target machine and does not depend on a repository checkout.

| File | Purpose |
|---|---|
| `open-cisco-zta.exe` | Client binary |
| `nssm.exe` | Service wrapper (2.24) |
| `install.ps1` | Install or upgrade the service |
| `verify.ps1` | Read-only post-install verification |
| `uninstall.ps1` | Uninstall (keeps config and keys by default) |
| `test-auth-watch.ps1` | End-to-end test for 407 re-authentication |
| `provision.ps1` | Provision the local identity with the Rust client |
| `BUILD-INFO.json` | Patch-series hashes, toolchain versions, binary SHA-256 |
| `SHA256SUMS.txt` | Hashes of every file in this directory |

## Prerequisites

- Windows 10/11 x64, elevated (Administrator) PowerShell (UAC disabled or already elevated).
- The official Cisco Secure Client / Duo Desktop is **not required** at runtime; the service only needs the identity material and `open-cisco-zta.exe`.
- **Identity issuance** is constrained by server-side policy, so this bundle cannot bootstrap a brand-new machine on its own:
  1. DHA device registration uses the machine TPM's SSE computer key (`C:\ProgramData\Duo\Keys\privatekey-*`). The key pair **can be created locally**: `open-cisco-zta tpm-create-key` creates an ECDSA P-256 key under Duo's deterministic storage primary and writes it in the same format (96 B `privatekey-*` + 88 B `publickey-*`). DHA accepts it for device registration.
  2. Even after a successful DHA registration, Cisco ACME still returns `rejectedIdentifier` for a brand-new device (the order/authz is accepted, but the challenge response is rejected). This is CA policy; the client cannot bypass it. **The certificate can only come from an official enrollment.**
- Target machines therefore fall into two groups:
  - **Existing identity** (kept from an official client install, or restored from a backup): run `provision.ps1 -SkipEnroll`, then `install.ps1`. No official client is needed at any point.
  - **Brand-new machine**: complete one official enrollment first to obtain the identity. A self-created TPM computer key only covers DHA registration, not certificate issuance.
- Posture compliance depends on a TPM posture key pair (`privatekey-zo-*` / `publickey-zo-*`). Self-enrollment does not create this pair; without it, posture self-reporting is skipped and the device falls out of compliance after about 15-25 minutes. Provide it with `-KeysDir`, or explicitly accept the degraded mode with `-AcceptNoPosture`.

## Deployment (three steps)

```powershell
cd <bundle-directory>

# 1. Identity
#    Existing identity (recommended, Rust-only):
powershell -ExecutionPolicy Bypass -File .\provision.ps1 -SkipEnroll
#    Or self-enroll (if the local TPM computer key is missing, create one first
#    with `tpm-create-key`; a brand-new device is still rejected by ACME, see
#    Prerequisites; finish enterprise SSO in the browser):
powershell -ExecutionPolicy Bypass -File .\provision.ps1

# 2. Install the service (defaults for InstallDir/ConfigDir/KeysDir below)
powershell -ExecutionPolicy Bypass -File .\install.ps1

# 3. Verify
powershell -ExecutionPolicy Bypass -File .\verify.ps1
```

`install.ps1` selects the identity backend from `cert_source` in `enrollment.json`:
`windows-store` reads the machine certificate store, `pem` reads
`ConfigDir\client_cert.pem` + `client_key.pem`.

Default layout: `InstallDir=C:\Program Files\open-cisco-zta`,
`ConfigDir=C:\ProgramData\open-cisco-zta\config`,
`KeysDir=C:\ProgramData\open-cisco-zta\keys`, service name `ZTNA-Client`,
SOCKS5h `127.0.0.1:1080`.

When upgrading, run `install.ps1 -WhatIf` first and confirm the paths match the
existing deployment, then add `-Force`; `-Force` stops and recreates the service.

## Creating a TPM computer key (optional)

If the machine has no `C:\ProgramData\Duo\Keys\privatekey-*`, the client can
create one:

```powershell
& 'C:\Program Files\open-cisco-zta\open-cisco-zta.exe' tpm-create-key --sign-test
```

The key is written to `C:\ProgramData\Duo\Keys` by default, as
`privatekey-<unix-timestamp>` / `publickey-<timestamp>`; `--out-dir`, `--suffix`,
and `--force` override this. The pair matches Duo's format (96 B private blob,
88 B public blob), and `enroll` selects the oldest `privatekey-*` in the
directory for DHA registration.

This key only covers DHA registration; certificate issuance for a brand-new
device is still refused by ACME (`rejectedIdentifier`) and cannot replace an
official enrollment.

## 407 (SSO re-authentication)

When the proxy returns 407, prefer letting the client capture and exchange the
cookie itself (run it in the target machine's user session, elevated PowerShell):

```powershell
& 'C:\Program Files\open-cisco-zta\open-cisco-zta.exe' -c "C:\ProgramData\open-cisco-zta\config" reauth
```

It opens a dedicated browser profile (`%LOCALAPPDATA%\open-cisco-zta\browser`,
which keeps the IdP session across runs) at the login URL recorded in the 407.
After you complete SSO, the client reads the `AUTHCODE_SSO_JWT` cookie carrying
`authorization_code`, exchanges it over the TPM device identity via mTLS, and
writes the token back to `ConfigDir`; the running service picks it up on the next
request (no restart). The only manual step is "run the command and sign in".

If automatic capture is unavailable (no Edge/Chrome, remote debugging blocked by
policy, or timeout), the command falls back to manual mode: open the URL in
`ConfigDir\proxy_reauth_url.txt`, complete SSO, and write the `AUTHCODE_SSO_JWT`
cookie verbatim to `ConfigDir\proxy_auth_token_inbox.txt`; the client exchanges
it within 3 seconds. `reauth --no-browser` enters manual mode directly.

Note: it must be the cookie set by the 407 login page whose payload contains
`authorization_code`. The SSO JWT from the enroll phase cannot substitute for it;
the proxy keeps returning 407 (the log will not show
`Detected authorization_code cookie` / `Exchange succeeded`).

## Uninstall

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1            # keep ConfigDir/KeysDir
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1 -PurgeIdentity   # remove the identity too
```
