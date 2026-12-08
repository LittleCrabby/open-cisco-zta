//! In-process memory scanner that harvests the newest Duo DHA payload JSON
//! straight out of Duo Desktop's address space (Windows only).
//!
//! Why: the server-side device-online verdict requires *fresh* payload
//! content (new `health_check_start_timestamp`) to keep flowing. Re-posting a
//! frozen payload gets 200 on the DHA endpoint but the verdict decays after
//! ~25 min and every data-plane CONNECT returns 403 compliance_issue. Duo
//! Desktop regenerates a payload every ~35 s (on demand, driven by IPC from
//! the Cisco ZTA agent), so the freshest content is always available in its
//! memory even though its own HTTPS reporting is firewalled off.
//!
//! Method: `VirtualQueryEx` + `ReadProcessMemory` walk of the committed,
//! readable regions; payloads are located by the `{"ai_agents"` start marker
//! (UTF-8 and UTF-16LE variants) and the `"wifi_fingerprint_includes_bssid":true}`
//! end marker; candidates are validated with serde_json and ranked by their
//! `health_check_start_timestamp`.

use std::ffi::c_void;
use std::path::Path;

use anyhow::{bail, Result};

const PROCESS_VM_READ: u32 = 0x0010;
const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
const MEM_COMMIT: u32 = 0x1000;
const TH32CS_SNAPPROCESS: u32 = 0x2;
const MAX_REGION: usize = 64 * 1024 * 1024;
const MAX_SCAN_ADDR: usize = 0x7FF_FFFF_FFFF;

/// PAGE_NOACCESS(0x01), EXECUTE(0x10) and guard/access-violation high bits
/// are not readable; everything else with a readable low byte is scanned.
fn region_readable(protect: u32) -> bool {
    matches!(
        protect & 0xff,
        0x02 | 0x04 | 0x06 | 0x20 | 0x40 | 0x80
    )
}

const START_MARK: &[u8] = b"{\"ai_agents\"";
/// UTF-16LE bytes of `START_MARK`.
const START_MARK_UTF16: &[u8] = b"{\x00\"\x00a\x00i\x00_\x00a\x00g\x00e\x00n\x00t\x00s\x00\"\x00";
const END_MARK: &str = "\"wifi_fingerprint_includes_bssid\":true}";
const TS_MARK: &str = "\"health_check_start_timestamp\":\"";
const PROCESS_NAME: &str = "duo desktop.exe";

#[repr(C)]
struct Mbi {
    base_address: *mut c_void,
    allocation_base: *mut c_void,
    allocation_protect: u32,
    _align1: u32,
    region_size: usize,
    state: u32,
    protect: u32,
    ty: u32,
    _align2: u32,
}

/// PROCESSENTRY32W is walked through a raw buffer: the Win32 x64 layout packs
/// the pointer-sized members without 8-byte alignment padding (verified
/// empirically — a 576-byte natural-layout struct triggers ERROR_BAD_LENGTH,
/// while a 568-byte buffer matches what ctypes/Go use). Offsets:
/// th32ProcessID @8 (u32), szExeFile @44 (260 UTF-16 code units).
const PROCESSENTRY32W_SIZE: usize = 568;
const PROCESSENTRY32W_PID_OFF: usize = 8;
const PROCESSENTRY32W_NAME_OFF: usize = 44;
const PROCESSENTRY32W_NAME_UNITS: usize = 260;

#[link(name = "kernel32")]
extern "system" {
    fn OpenProcess(desired_access: u32, inherit_handle: i32, pid: u32) -> *mut c_void;
    fn ReadProcessMemory(
        process: *mut c_void,
        base_address: *const c_void,
        buffer: *mut c_void,
        size: usize,
        bytes_read: *mut usize,
    ) -> i32;
    fn VirtualQueryEx(
        process: *mut c_void,
        address: *const c_void,
        info: *mut Mbi,
        length: usize,
    ) -> usize;
    fn CloseHandle(handle: *mut c_void) -> i32;
    fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut c_void;
    fn Process32FirstW(snapshot: *mut c_void, entry: *mut u8) -> i32;
    fn Process32NextW(snapshot: *mut c_void, entry: *mut u8) -> i32;
}

/// Finds the PID of `Duo Desktop.exe` via the tool-help snapshot.
pub fn find_duo_pid() -> Option<u32> {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap as isize == -1 {
            return None;
        }
        let mut buf = vec![0u8; PROCESSENTRY32W_SIZE];
        buf[0..4].copy_from_slice(&(PROCESSENTRY32W_SIZE as u32).to_le_bytes());
        let mut pid = None;
        if Process32FirstW(snap, buf.as_mut_ptr()) != 0 {
            loop {
                let name_u16: Vec<u16> = buf
                    [PROCESSENTRY32W_NAME_OFF..PROCESSENTRY32W_NAME_OFF + PROCESSENTRY32W_NAME_UNITS * 2]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .take_while(|&c| c != 0)
                    .collect();
                let name = String::from_utf16_lossy(&name_u16);
                if name.to_lowercase() == PROCESS_NAME {
                    pid = Some(u32::from_le_bytes(
                        buf[PROCESSENTRY32W_PID_OFF..PROCESSENTRY32W_PID_OFF + 4].try_into().unwrap(),
                    ));
                    break;
                }
                if Process32NextW(snap, buf.as_mut_ptr()) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        pid
    }
}

/// Extracts the timestamp that ranks a payload's freshness.
fn extract_ts(json: &str) -> Option<&str> {
    let i = json.find(TS_MARK)? + TS_MARK.len();
    json.get(i..i + 19) // "YYYY-MM-DD HH:MM:SS"
}

/// Scans one process and returns all valid payloads, keyed by timestamp.
fn scan_pid(pid: u32) -> Result<Vec<(String, String)>> {
    unsafe {
        let proc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, 0, pid);
        if proc.is_null() {
            bail!("OpenProcess({pid}) failed (err {})", std::io::Error::last_os_error());
        }
        let mut payloads: Vec<(String, String)> = Vec::new();
        let mut addr: usize = 0;
        while addr < MAX_SCAN_ADDR {
            let mut mbi = Mbi {
                base_address: std::ptr::null_mut(),
                allocation_base: std::ptr::null_mut(),
                allocation_protect: 0,
                _align1: 0,
                region_size: 0,
                state: 0,
                protect: 0,
                ty: 0,
                _align2: 0,
            };
            if VirtualQueryEx(proc, addr as *const c_void, &mut mbi, std::mem::size_of::<Mbi>()) == 0 {
                break;
            }
            let size = mbi.region_size;
            if size == 0 {
                break;
            }
            if mbi.state == MEM_COMMIT && region_readable(mbi.protect) && size <= MAX_REGION {
                let mut buf = vec![0u8; size];
                let mut got: usize = 0;
                if ReadProcessMemory(
                    proc,
                    addr as *const c_void,
                    buf.as_mut_ptr() as *mut c_void,
                    size,
                    &mut got,
                ) != 0
                    && got > 0
                {
                    let data = &buf[..got];
                    harvest(data, &mut payloads);
                }
            }
            addr = match addr.checked_add(size) {
                Some(a) => a,
                None => break,
            };
        }
        CloseHandle(proc);
        Ok(payloads)
    }
}

/// Finds payload JSON candidates in one region dump and records valid ones.
fn harvest(data: &[u8], out: &mut Vec<(String, String)>) {
    for pat in [START_MARK, START_MARK_UTF16] {
        let mut start = 0usize;
        while let Some(rel) = find_sub(&data[start..], pat) {
            let i = start + rel;
            start = i + 1;
            let window: String = if pat.len() == START_MARK.len() {
                String::from_utf8_lossy(&data[i..(i + 65536).min(data.len())]).into_owned()
            } else {
                let slice = &data[i..(i + 131072).min(data.len())];
                let u16s: Vec<u16> = slice
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&u16s)
            };
            let Some(end) = window.find(END_MARK) else { continue };
            let js = &window[..end + END_MARK.len()];
            if serde_json::from_str::<serde_json::Value>(js).is_err() {
                continue;
            }
            let Some(ts) = extract_ts(js) else { continue };
            if let Some((_prev_ts, prev_js)) = out.iter_mut().find(|(t, _)| t == ts) {
                if js.len() > prev_js.len() {
                    *prev_js = js.to_string();
                }
            } else {
                out.push((ts.to_string(), js.to_string()));
            }
        }
    }
}

fn find_sub(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}

/// Returns `(timestamp, json)` of the freshest payload in Duo Desktop's memory.
pub fn newest_payload() -> Result<(String, String)> {
    let Some(pid) = find_duo_pid() else {
        bail!("Duo Desktop.exe is not running");
    };
    let payloads = scan_pid(pid)?;
    if payloads.is_empty() {
        bail!("no DHA payload found in Duo Desktop memory (pid {pid})");
    }
    let best = payloads.into_iter().max_by(|a, b| a.0.cmp(&b.0)).unwrap();
    Ok(best)
}

// ---------------------------------------------------------------------------
// DHA.SSE.Trigger harvesting
// ---------------------------------------------------------------------------

/// A `DHA.SSE.Trigger` message the Cisco agent delivered to Duo Desktop.
///
/// Decompile reference (DuoDeviceHealthLibrary): the agent hands Duo a JSON
/// `{requestId, reportUrl, orgId, userId, duoDeviceId, ztnaDeviceId, txid,
/// async, method:"DHA.SSE.Trigger", connectionId}`; Duo then performs a health
/// check, embeds `txid` + `reporting_identifiers` into the payload, has the
/// result signed with the device computer key and POSTs
/// `{"secure_payload":{base64_payload_data, signatures{device_signature}}}` to
/// `reportUrl`. Server-side compliance counting is (empirically) tied to the
/// attributed fields — reports without them are accepted but not counted.
#[derive(Debug, Clone)]
pub struct SseTrigger {
    pub txid: String,
    pub url: String,
    pub org_id: String,
    pub user_id: String,
    pub duo_device_id: String,
    pub ztna_device_id: String,
}

const TRIG_MARK_1: &[u8] = b"{\"requestId\":\"";
const TRIG_MARK_16: &[u8] = b"{\x00\"\x00r\x00e\x00q\x00u\x00e\x00s\x00t\x00I\x00d\x00\"\x00:\x00\"\x00";
const TRIG_METHOD_1: &[u8] = b"DHA.SSE.Trigger";
const TRIG_METHOD_16: &[u8] = &[
    b'D', 0, b'H', 0, b'A', 0, b'.', 0, b'S', 0, b'S', 0, b'E', 0, b'.', 0, b'T', 0, b'r', 0,
    b'i', 0, b'g', 0, b'g', 0, b'e', 0, b'r', 0,
];

/// Decodes one trigger JSON candidate (ASCII or UTF-16 window after the mark).
fn trig_from_window(window: &str) -> Option<SseTrigger> {
    let end = window.find('}')?;
    let js = &window[..=end];
    if !js.contains("DHA.SSE.Trigger") {
        return None;
    }
    let v: serde_json::Value = serde_json::from_str(js).ok()?;
    let g = |k: &str| -> Option<String> { v.get(k).and_then(|x| x.as_str()).map(str::to_string) };
    Some(SseTrigger {
        txid: g("txid")?,
        url: g("reportUrl")?.replace("\\/", "/"),
        org_id: g("orgId")?,
        user_id: g("userId")?,
        duo_device_id: g("duoDeviceId")?,
        ztna_device_id: g("ztnaDeviceId")?,
    })
}

fn harvest_triggers_in(data: &[u8], out: &mut Vec<SseTrigger>, seen: &mut std::collections::HashSet<String>) {
    for (mark, method) in [(TRIG_MARK_1, TRIG_METHOD_1), (TRIG_MARK_16, TRIG_METHOD_16)] {
        let mut start = 0usize;
        while let Some(rel) = find_sub(&data[start..], mark) {
            let i = start + rel;
            start = i + 1;
            // Fast reject: the method tag must be nearby (same object).
            if find_sub(&data[i..(i + 2048).min(data.len())], method).is_none() {
                continue;
            }
            let window: String = if mark.len() == TRIG_MARK_1.len() {
                String::from_utf8_lossy(&data[i..(i + 2048).min(data.len())]).into_owned()
            } else {
                let slice = &data[i..(i + 4096).min(data.len())];
                let u16s: Vec<u16> = slice
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&u16s)
            };
            if let Some(t) = trig_from_window(&window) {
                if seen.insert(t.txid.clone()) {
                    out.push(t);
                }
            }
        }
    }
}

/// Collects every distinct `DHA.SSE.Trigger` currently visible in Duo
/// Desktop's memory. Old triggers linger in the heap, so the caller is
/// expected to de-duplicate by `txid` across scans.
pub fn harvest_triggers() -> Result<Vec<SseTrigger>> {
    let Some(pid) = find_duo_pid() else {
        bail!("Duo Desktop.exe is not running");
    };
    unsafe {
        let proc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, 0, pid);
        if proc.is_null() {
            bail!("OpenProcess({pid}) failed (err {})", std::io::Error::last_os_error());
        }
        let mut out: Vec<SseTrigger> = Vec::new();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        let mut addr: usize = 0;
        while addr < MAX_SCAN_ADDR {
            let mut mbi = Mbi {
                base_address: std::ptr::null_mut(),
                allocation_base: std::ptr::null_mut(),
                allocation_protect: 0,
                _align1: 0,
                region_size: 0,
                state: 0,
                protect: 0,
                ty: 0,
                _align2: 0,
            };
            if VirtualQueryEx(proc, addr as *const c_void, &mut mbi, std::mem::size_of::<Mbi>()) == 0 {
                break;
            }
            let size = mbi.region_size;
            if size == 0 {
                break;
            }
            if mbi.state == MEM_COMMIT && region_readable(mbi.protect) && size <= MAX_REGION {
                let mut buf = vec![0u8; size];
                let mut got: usize = 0;
                if ReadProcessMemory(
                    proc,
                    addr as *const c_void,
                    buf.as_mut_ptr() as *mut c_void,
                    size,
                    &mut got,
                ) != 0
                    && got > 0
                {
                    harvest_triggers_in(&buf[..got], &mut out, &mut seen);
                }
            }
            addr = match addr.checked_add(size) {
                Some(a) => a,
                None => break,
            };
        }
        CloseHandle(proc);
        Ok(out)
    }
}

/// Current freshness marker of the payload file (empty when missing/unreadable).
fn file_ts(path: &Path) -> String {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| extract_ts(s.trim()).map(|t| t.to_string()))
        .unwrap_or_default()
}

/// Overwrites `payload_path` with the freshest Duo-memory payload if it is
/// newer than what the file already holds. Returns `Ok(true)` when the file
/// was refreshed.
pub fn refresh_payload_file(payload_path: &Path) -> Result<bool> {
    let (ts, json) = newest_payload()?;
    if ts <= file_ts(payload_path) {
        return Ok(false);
    }
    std::fs::write(payload_path, json.as_bytes())?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Live scan — skipped automatically when Duo Desktop is not running.
    #[test]
    fn test_live_duo_scan() {
        let Some(pid) = find_duo_pid() else {
            eprintln!("skipping: Duo Desktop not running");
            return;
        };
        let payloads = scan_pid(pid).expect("scan failed");
        assert!(!payloads.is_empty(), "no payloads found in Duo memory");
        for (ts, js) in &payloads {
            assert_eq!(ts.len(), 19, "timestamp format");
            assert!(js.starts_with('{') && js.ends_with('}'));
            assert!(serde_json::from_str::<serde_json::Value>(js).is_ok());
        }
        let (ts, js) = newest_payload().expect("newest_payload failed");
        eprintln!("newest payload {ts} ({} bytes)", js.len());
    }

    #[test]
    fn test_harvest_extracts_valid_payload() {
        let mut json = String::from("{\"ai_agents\":{},\"health_check_start_timestamp\":\"2026-12-04 06:27:08\",\"wifi_fingerprint_includes_bssid\":true}");
        let mut utf16 = Vec::new();
        for c in json.encode_utf16() {
            utf16.extend_from_slice(&c.to_le_bytes());
        }
        // Prefix garbage so the marker is not at offset 0.
        let mut data = b"junk\x00junk".to_vec();
        data.extend_from_slice(json.as_bytes());
        data.extend_from_slice(b"\x00pad");
        let mut data16 = b"junk".to_vec();
        data16.extend_from_slice(&utf16);

        let mut out = Vec::new();
        harvest(&data, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, "2026-12-04 06:27:08");

        let mut out16 = Vec::new();
        harvest(&data16, &mut out16);
        assert_eq!(out16.len(), 1);
        assert_eq!(out16[0].0, "2026-12-04 06:27:08");
        assert_eq!(out16[0].1, json);
        let _ = &mut json;
    }
}
