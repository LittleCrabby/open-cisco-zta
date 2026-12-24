# Windows Service Deployment

This directory contains PowerShell scripts to run `open-cisco-zta.exe` as a
Windows service via [NSSM](https://nssm.cc/) (`ZTNA-Client`), listening on a
local SOCKS5h proxy (default `127.0.0.1:1080`).

## Layout

| File | Purpose |
|---|---|
| `open-cisco-zta.exe` | Client binary |
| `nssm.exe` | Service wrapper (2.24) |
| `install.ps1` | Install or upgrade the service |
| `verify.ps1` | Read-only post-install verification |
| `uninstall.ps1` | Remove the service (keeps config and keys by default) |
| `provision.ps1` | Prepare the local identity before installing the service |
| `ocz-start.ps1` / `ocz-start.cmd` | Start helper |
| `ocz-stop.ps1` / `ocz-stop.cmd` | Stop helper |
| `SHA256SUMS.txt` | SHA-256 manifest for the payload |
| `BUILD-INFO.json` | Optional build provenance (checked when present) |

## Prerequisites

- Windows 10/11 x64, elevated PowerShell.
- An existing enrollment (`enrollment.json`) and client identity (PEM files,
  or a Windows certificate-store identity imported with `import-official`).
  The installer never starts SSO on its own.
- Place `nssm.exe` next to `install.ps1` and `open-cisco-zta.exe`, along with
  `SHA256SUMS.txt` containing the hash of `open-cisco-zta.exe`.

## Install

```powershell
cd <payload directory>

# 1. Prepare identity (see provision.ps1 -Help for options)
powershell -ExecutionPolicy Bypass -File .\provision.ps1

# 2. Install / upgrade the service
powershell -ExecutionPolicy Bypass -File .\install.ps1

# 3. Verify
powershell -ExecutionPolicy Bypass -File .\verify.ps1
```

`install.ps1` verifies the binary against `SHA256SUMS.txt` (and
`BUILD-INFO.json` if present), writes private ACLs on the config directory,
registers `ZTNA-Client` with automatic restart, and copies the payload into
`C:\Program Files\open-cisco-zta`.

Default layout: `InstallDir=C:\Program Files\open-cisco-zta`,
`ConfigDir=C:\ProgramData\open-cisco-zta\config`,
`KeysDir=C:\ProgramData\open-cisco-zta\keys`, service `ZTNA-Client`,
SOCKS5h `127.0.0.1:1080`.

## 407 SSO re-authentication

When the SSO session expires, the proxy replies `407` with a
`proxy-authenticate` challenge. The challenge URL is written to
`proxy_reauth_url.txt` in the config directory. You can then either:

- run `open-cisco-zta reauth` to open a dedicated browser profile and capture
  `AUTHCODE_SSO_JWT` over CDP, or
- complete the login in a browser manually and run `open-cisco-zta auth` to
  paste the cookie (or pass it with `--token-file`).

The resulting session token is stored in `proxy_auth_token` and picked up by
the running daemon without a restart.

## Uninstall

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall.ps1
```

Configuration, enrollment, and keys are preserved by default; use the script's
switch to remove them explicitly.
