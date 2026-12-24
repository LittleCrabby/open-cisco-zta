//! CNG (NCrypt) signing for the Duo `registration_signature` and for DPoP
//! proofs whose key is bound server-side to the CNG container public key.
//!
//! Protocol reference (IL analysis of DuoDeviceHealthLibrary, 2026):
//! Duo Desktop CryptoService computes `registration_signature` via
//! `SignWithKspKeypair(enrollKeypairName, payloadBytes)`:
//! - key:  ECDSA P-256 persisted key from "Microsoft Software Key Storage
//!   Provider" (ECDsaAdapter ctor: CngKey.Open(SoftwareKSP, name,
//!   MachineKey fallback UserKey)),
//! - digest: SHA-256(SHA-256(payload)) (ComputeSha256Hash + ECDsaCng.SignData
//!   re-hash),
//! - encoding: r||s exported as ASN.1 DER, then standard base64.
//!
//! Both `device_signature` (TPM computer key, double SHA-256) and
//! `registration_signature` (this module) cover the same payload bytes.

use anyhow::{bail, Context, Result};

pub const MS_KEY_STORAGE_PROVIDER: &str = "Microsoft Software Key Storage Provider";
pub const MS_PLATFORM_CRYPTO_PROVIDER: &str = "Microsoft Platform Crypto Provider";

/// Open a KSP key: machine scope first, then user scope. Returns (prov, key).
#[cfg(windows)]
use windows_sys::Win32::Security::Cryptography::{
    NCRYPT_KEY_HANDLE, NCRYPT_PROV_HANDLE,
};

#[cfg(windows)]
unsafe fn ncrypt_open_key_any_scope(
    provider: &str,
    key_name: &str,
) -> Result<(NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE)> {
    use windows_sys::Win32::Security::Cryptography::{
        NCryptFreeObject, NCryptOpenKey, NCryptOpenStorageProvider, NCRYPT_FLAGS,
        NCRYPT_MACHINE_KEY_FLAG,
    };
    let provider_name: Vec<u16> = provider
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut prov: NCRYPT_PROV_HANDLE = 0;
    let st = NCryptOpenStorageProvider(&mut prov, provider_name.as_ptr(), 0);
    if st != 0 {
        bail!("NCryptOpenStorageProvider({provider}) failed: {st:#x}");
    }

    let key_name_w: Vec<u16> = key_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut key: NCRYPT_KEY_HANDLE = 0;
    // CryptoService tries the machine scope first, then user scope.
    let mut st =
        NCryptOpenKey(prov, &mut key, key_name_w.as_ptr(), 0, NCRYPT_MACHINE_KEY_FLAG);
    if st != 0 {
        st = NCryptOpenKey(prov, &mut key, key_name_w.as_ptr(), 0, 0 as NCRYPT_FLAGS);
    }
    if st != 0 {
        let _ = NCryptFreeObject(prov);
        bail!("NCryptOpenKey({key_name}) in {provider} failed: {st:#x}");
    }
    Ok((prov, key))
}

/// Sign a pre-computed digest with the ECDSA P-256 KSP key `key_name`,
/// returning the bare fixed-size `r||s` pair (64 bytes for P-256).
#[cfg(windows)]
pub fn sign_ecdsa_digest_raw(key_name: &str, digest: &[u8]) -> Result<Vec<u8>> {
    sign_ecdsa_digest_raw_prov(key_name, digest, MS_KEY_STORAGE_PROVIDER)
}

/// Same as [`sign_ecdsa_digest_raw`] but with an explicit KSP provider name
/// (e.g. "Microsoft Platform Crypto Provider" for TPM-backed official keys).
#[cfg(windows)]
pub fn sign_ecdsa_digest_raw_prov(
    key_name: &str,
    digest: &[u8],
    provider: &str,
) -> Result<Vec<u8>> {
    use windows_sys::Win32::Security::Cryptography::{
        NCryptFreeObject, NCryptSignHash, NCRYPT_FLAGS, NCRYPT_SILENT_FLAG,
    };

    unsafe {
        let (prov, key) = ncrypt_open_key_any_scope(provider, key_name)?;

        // Size query, then sign. ECDSA needs no padding info (NULL).
        let mut sig_len: u32 = 0;
        let flags: NCRYPT_FLAGS = NCRYPT_SILENT_FLAG;
        let st = NCryptSignHash(
            key,
            std::ptr::null(),
            digest.as_ptr(),
            digest.len() as u32,
            std::ptr::null_mut(),
            0,
            &mut sig_len,
            flags,
        );
        if st != 0 {
            let _ = NCryptFreeObject(key);
            let _ = NCryptFreeObject(prov);
            bail!("NCryptSignHash (size query) failed: {st:#x}");
        }

        let mut sig_blob = vec![0u8; sig_len as usize];
        let mut out_len: u32 = 0;
        let st = NCryptSignHash(
            key,
            std::ptr::null(),
            digest.as_ptr(),
            digest.len() as u32,
            sig_blob.as_mut_ptr(),
            sig_len,
            &mut out_len,
            flags,
        );
        let _ = NCryptFreeObject(key);
        let _ = NCryptFreeObject(prov);
        if st != 0 {
            bail!("NCryptSignHash failed: {st:#x}");
        }
        sig_blob.truncate(out_len as usize);

        match parse_cng_ecdsa_signature(&sig_blob) {
            Some((r, s)) => {
                let mut out = Vec::with_capacity(r.len() + s.len());
                out.extend_from_slice(&r);
                out.extend_from_slice(&s);
                Ok(out)
            }
            None if sig_blob.len() == 2 * 32 => {
                // NCryptSignHash may return the bare fixed-size r||s pair
                // instead of the BCRYPT_ECDSA_SIGNATURE blob.
                tracing::debug!("CNG signature blob: bare 64-byte r||s");
                Ok(sig_blob)
            }
            None => {
                anyhow::bail!(
                    "unexpected CNG ECDSA signature blob: len={} magic={:?}",
                    sig_blob.len(),
                    &sig_blob[..sig_blob.len().min(8)]
                )
            }
        }
    }
}

#[cfg(not(windows))]
pub fn sign_ecdsa_digest_raw(_key_name: &str, _digest: &[u8]) -> Result<Vec<u8>> {
    bail!("CNG signing is only available on Windows")
}

/// Sign a pre-computed digest, returning the ASN.1 DER encoded ECDSA signature.
///
/// Note: the digest must be exactly what the verifier feeds to the ECDSA
/// verify operation. Duo's convention (verified from IL) is
/// `SHA256(SHA256(payload))` — see `register_duo_device`.
#[cfg(windows)]
pub fn sign_ecdsa_digest_der(key_name: &str, digest: &[u8]) -> Result<Vec<u8>> {
    let raw = sign_ecdsa_digest_raw(key_name, digest)?;
    let (r, s) = raw
        .split_at_checked(raw.len() / 2)
        .map(|(r, s)| (r.to_vec(), s.to_vec()))
        .context("CNG raw signature must be even length")?;
    Ok(der_encode_ecdsa_signature(&r, &s))
}

#[cfg(not(windows))]
pub fn sign_ecdsa_digest_der(_key_name: &str, _digest: &[u8]) -> Result<Vec<u8>> {
    bail!("CNG signing is only available on Windows")
}

/// Export the public key coordinates `(x, y)` of the ECDSA P-256 KSP key
/// `key_name` (each 32 bytes, big-endian) via `NCryptExportKey`.
#[cfg(windows)]
pub fn export_pubkey_coords(key_name: &str) -> Result<(Vec<u8>, Vec<u8>)> {
    export_pubkey_coords_prov(key_name, MS_KEY_STORAGE_PROVIDER)
}

/// Same as [`export_pubkey_coords`] with an explicit KSP provider name.
#[cfg(windows)]
pub fn export_pubkey_coords_prov(
    key_name: &str,
    provider: &str,
) -> Result<(Vec<u8>, Vec<u8>)> {
    use windows_sys::Win32::Security::Cryptography::{
        NCryptExportKey, NCryptFreeObject, NCRYPT_FLAGS,
    };

    unsafe {
        let (prov, key) = ncrypt_open_key_any_scope(provider, key_name)?;

        let blob_type: Vec<u16> = "ECCPUBLICBLOB".encode_utf16().chain(std::iter::once(0)).collect();

        let mut blob_len: u32 = 0;
        let st = NCryptExportKey(
            key,
            0,
            blob_type.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            0,
            &mut blob_len,
            0 as NCRYPT_FLAGS,
        );
        if st != 0 {
            let _ = NCryptFreeObject(key);
            let _ = NCryptFreeObject(prov);
            bail!("NCryptExportKey (size query) failed: {st:#x}");
        }

        let mut blob = vec![0u8; blob_len as usize];
        let mut out_len: u32 = 0;
        let st = NCryptExportKey(
            key,
            0,
            blob_type.as_ptr(),
            std::ptr::null(),
            blob.as_mut_ptr(),
            blob_len,
            &mut out_len,
            0 as NCRYPT_FLAGS,
        );
        let _ = NCryptFreeObject(key);
        let _ = NCryptFreeObject(prov);
        if st != 0 {
            bail!("NCryptExportKey failed: {st:#x}");
        }
        blob.truncate(out_len as usize);

        // ECC public blob: magic "ECS1" (4 bytes), cbKey (u32 LE), then X and
        // Y, each cbKey bytes big-endian.
        if blob.len() < 8 || &blob[0..4] != b"ECS1" {
            bail!("unexpected ECC public blob: len={}", blob.len());
        }
        let cb = u32::from_le_bytes([blob[4], blob[5], blob[6], blob[7]]) as usize;
        if blob.len() < 8 + 2 * cb {
            bail!("truncated ECC public blob: len={} cb={cb}", blob.len());
        }
        Ok((blob[8..8 + cb].to_vec(), blob[8 + cb..8 + 2 * cb].to_vec()))
    }
}

#[cfg(not(windows))]
pub fn export_pubkey_coords(_key_name: &str) -> Result<(Vec<u8>, Vec<u8>)> {
    bail!("CNG key export is only available on Windows")
}

/// Create a persisted ECDSA P-256 CNG key for use as the ACME account key.
///
/// This mirrors the official agent's persisted account key path (its
/// `AcmeEnroller` calls `GetAccountPubKey` / `SignDataWithAccountKey` on a
/// machine-stable key rather than an ephemeral one). The private part never
/// leaves the CNG provider: with `MS_PLATFORM_CRYPTO_PROVIDER` it is
/// TPM-resident, with `MS_KEY_STORAGE_PROVIDER` it is software-persisted.
///
/// `machine = true` creates a `LM` key visible to the service; `overwrite`
/// maps to `NCRYPT_OVERWRITE_KEY_FLAG`.
#[cfg(windows)]
pub fn create_p256_key_prov(
    container: &str,
    provider: &str,
    machine: bool,
    overwrite: bool,
) -> Result<()> {
    use windows_sys::Win32::Security::Cryptography::{
        NCryptCreatePersistedKey, NCryptFinalizeKey, NCryptFreeObject,
        NCryptOpenStorageProvider, NCRYPT_ECDSA_P256_ALGORITHM, NCRYPT_FLAGS,
        NCRYPT_KEY_HANDLE, NCRYPT_MACHINE_KEY_FLAG, NCRYPT_OVERWRITE_KEY_FLAG,
        NCRYPT_PROV_HANDLE,
    };

    unsafe {
        let provider_name: Vec<u16> = provider
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut prov: NCRYPT_PROV_HANDLE = 0;
        let st = NCryptOpenStorageProvider(&mut prov, provider_name.as_ptr(), 0);
        if st != 0 {
            bail!("NCryptOpenStorageProvider({provider}) failed: {st:#x}");
        }

        let key_name: Vec<u16> = container.encode_utf16().chain(std::iter::once(0)).collect();
        let mut flags: NCRYPT_FLAGS = if machine { NCRYPT_MACHINE_KEY_FLAG } else { 0 };
        if overwrite {
            flags |= NCRYPT_OVERWRITE_KEY_FLAG;
        }
        let mut key: NCRYPT_KEY_HANDLE = 0;
        let st = NCryptCreatePersistedKey(
            prov,
            &mut key,
            NCRYPT_ECDSA_P256_ALGORITHM,
            key_name.as_ptr(),
            0,
            flags,
        );
        if st != 0 {
            let _ = NCryptFreeObject(prov);
            bail!(
                "NCryptCreatePersistedKey({container}) in {provider} failed: {st:#x} \
                 (if the container already exists, pass --force)"
            );
        }

        let st = NCryptFinalizeKey(key, 0);
        if st != 0 {
            let _ = NCryptFreeObject(key);
            let _ = NCryptFreeObject(prov);
            bail!("NCryptFinalizeKey({container}) failed: {st:#x}");
        }

        let _ = NCryptFreeObject(key);
        let _ = NCryptFreeObject(prov);
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn create_p256_key_prov(
    _container: &str,
    _provider: &str,
    _machine: bool,
    _overwrite: bool,
) -> Result<()> {
    bail!("CNG key creation is only available on Windows")
}

/// Parse a `BCRYPT_ECDSA_SIGNATURE` blob: magic "ECS1" (4 bytes),
/// `cbSignature` (u32 LE), then `r` and `s`, each `cbSignature` bytes.
#[cfg(windows)]
fn parse_cng_ecdsa_signature(blob: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if blob.len() < 8 || &blob[0..4] != b"ECS1" {
        return None;
    }
    let cb = u32::from_le_bytes([blob[4], blob[5], blob[6], blob[7]]) as usize;
    if blob.len() < 8 + 2 * cb {
        return None;
    }
    Some((blob[8..8 + cb].to_vec(), blob[8 + cb..8 + 2 * cb].to_vec()))
}

/// Minimal ASN.1 DER encoder for `SEQUENCE { INTEGER r, INTEGER s }`.
fn der_encode_ecdsa_signature(r: &[u8], s: &[u8]) -> Vec<u8> {
    fn der_integer(v: &[u8]) -> Vec<u8> {
        // strip leading zeros
        let mut i = 0;
        while i < v.len() - 1 && v[i] == 0 {
            i += 1;
        }
        let v = &v[i..];
        let mut out = Vec::with_capacity(v.len() + 3);
        if v[0] & 0x80 != 0 {
            out.push(0x00);
        }
        out.extend_from_slice(v);
        let len = out.len();
        let mut whole = vec![0x02];
        if len >= 0x80 {
            whole.push(0x81);
        }
        whole.push(len as u8);
        whole.extend_from_slice(&out);
        whole
    }

    let r_int = der_integer(r);
    let s_int = der_integer(s);
    let body_len = r_int.len() + s_int.len();

    let mut out = vec![0x30];
    if body_len >= 0x80 {
        out.push(0x81);
    }
    out.push(body_len as u8);
    out.extend_from_slice(&r_int);
    out.extend_from_slice(&s_int);
    out
}
