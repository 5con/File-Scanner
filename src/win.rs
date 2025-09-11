use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;

use anyhow::{anyhow, Result};
use humansize::{format_size, DECIMAL};
use log::info;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::Storage::FileSystem::{
    FindFirstStreamW, FindNextStreamW, GetDiskFreeSpaceExW, GetFileAttributesW, GetVolumeInformationW,
    FindClose, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_SYSTEM, FIND_STREAM_INFO_STANDARD,
};
use windows::Win32::Security::{GetFileSecurityW, GetSecurityDescriptorOwner, LookupAccountSidW, OWNER_SECURITY_INFORMATION};
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, BOOL};
use windows::Win32::System::SystemInformation::GetLogicalDrives;

use crate::scan::DriveSummary;

#[derive(Debug, Default, Clone)]
pub struct WinSignals {
    pub is_hidden_or_system: bool,
    pub has_ads_streams: bool,
    pub owner_suspicious: bool,
    pub exe_unsigned_suspect: bool,
}

pub fn run_enumerate_and_scan(min_score: i32, max_findings: usize, json: bool, verify_signatures: bool) -> anyhow::Result<()> {
    let drives = enumerate_drive_roots()?;
    for root in drives {
        let summary = get_volume_summary(&root)?;
        super::scan::report_findings(super::scan::scan_path(&root, verify_signatures)?, min_score, max_findings, json);
    }
    Ok(())
}

pub fn enumerate_drive_roots() -> Result<Vec<PathBuf>> {
    let mask = unsafe { GetLogicalDrives() };
    let mut roots = Vec::new();
    for i in 0..26u32 {
        if (mask & (1 << i)) != 0 {
            let letter = (b'A' + (i as u8)) as char;
            let path = format!("{}:\\", letter);
            roots.push(PathBuf::from(path));
        }
    }
    Ok(roots)
}

pub fn get_volume_summary(root: &PathBuf) -> Result<DriveSummary> {
    let root_w: Vec<u16> = OsString::from(root.as_os_str()).encode_wide().chain(Some(0)).collect();
    let root_pcw = PCWSTR(root_w.as_ptr());

    let mut total = 0u64;
    let mut free = 0u64;
    let mut avail = 0u64;
    let ok = unsafe { GetDiskFreeSpaceExW(root_pcw, &mut avail, &mut total, &mut free) };
    if !ok.as_bool() {
        return Err(anyhow!("GetDiskFreeSpaceExW failed"));
    }

    // filesystem name
    let mut fs_name_buf = [0u16; 256];
    let ok2 = unsafe {
        GetVolumeInformationW(
            root_pcw,
            PWSTR(std::ptr::null_mut()),
            0,
            None,
            None,
            None,
            PWSTR(fs_name_buf.as_mut_ptr()),
            fs_name_buf.len() as u32,
        )
    };
    let fs_name = if ok2.as_bool() { widestr_to_string(&fs_name_buf) } else { "unknown".into() };

    let summary = DriveSummary {
        root: root.clone(),
        fs_name,
        total_bytes: total,
        free_bytes: free,
    };

    println!(
        "Drive: {}  FS: {}  Total: {}  Free: {}",
        summary.root.display(),
        summary.fs_name,
        format_size(summary.total_bytes, DECIMAL),
        format_size(summary.free_bytes, DECIMAL)
    );
    Ok(summary)
}

fn widestr_to_string(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    OsString::from_wide(&buf[..len]).to_string_lossy().into_owned()
}

pub fn gather_windows_file_signals(path: &std::path::Path) -> Result<WinSignals> {
    let path_w: Vec<u16> = OsString::from(path.as_os_str()).encode_wide().chain(Some(0)).collect();
    let path_pcw = PCWSTR(path_w.as_ptr());
    let attrs = unsafe { GetFileAttributesW(path_pcw) };
    let mut sig = WinSignals::default();
    if attrs.0 == u32::MAX { return Ok(sig); }
    if (attrs.0 & (FILE_ATTRIBUTE_HIDDEN.0 | FILE_ATTRIBUTE_SYSTEM.0)) != 0 {
        sig.is_hidden_or_system = true;
    }

    // ADS detection: use FindFirstStreamW/FindNextStreamW
    unsafe {
        let mut data = std::mem::zeroed::<FIND_STREAM_INFO_STANDARD>();
        let handle = FindFirstStreamW(path_pcw, 0, &mut data as *mut _ as *mut _, 0);
        if handle.0 != -1isize {
            let mut has_alt = false;
            loop {
                let name = widestr_to_string(&data.cStreamName);
                if name.starts_with(":") && !name.starts_with(":$DATA") {
                    has_alt = true;
                }
                if !FindNextStreamW(handle, &mut data as *mut _ as *mut _).as_bool() {
                    break;
                }
            }
            sig.has_ads_streams = has_alt;
            let _ = FindClose(handle);
        }
    }

    // Owner information
    match get_file_owner_name(path) {
        Ok(Some(owner)) => {
            let p = path.to_string_lossy().to_lowercase();
            if (p.contains(":\\windows\\") && owner.contains("Users")) || (p.contains(":\\users\\") && (owner.eq_ignore_ascii_case("system") || owner.contains("TrustedInstaller"))) {
                sig.owner_suspicious = true;
            }
        }
        Ok(None) => {
            sig.owner_suspicious = true; // unknown owner
        }
        Err(_) => {
            sig.owner_suspicious = true;
        }
    }

    // Unsigned executable heuristic: if .exe and not signed (full wintrust verification is complex; mark unknown as suspect)
    if let Some(ext) = path.extension().and_then(|s| s.to_str()) {
        if ext.eq_ignore_ascii_case("exe") {
            // Without Wintrust, we cannot definitively verify. Mark as suspect if not in Program Files.
            let suspect_loc = path.to_string_lossy().contains(":\\Users\\")
                || path.to_string_lossy().contains(":\\Windows\\Temp\\")
                || path.to_string_lossy().contains(":\\Temp\\");
            sig.exe_unsigned_suspect = suspect_loc;
        }
    }

    Ok(sig)
}

pub fn verify_pe_signature(path: &std::path::Path) -> Result<bool> {
    use windows::Win32::Security::WinTrust::*;
    use windows::Win32::Security::Cryptography::*;
    use windows::Win32::Foundation::*;

    let path_w: Vec<u16> = OsString::from(path.as_os_str()).encode_wide().chain(Some(0)).collect();
    unsafe {
        let mut file_info = WINTRUST_FILE_INFO::default();
        file_info.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
        file_info.pcwszFilePath = PCWSTR(path_w.as_ptr());

        let mut data = WINTRUST_DATA::default();
        data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
        data.dwUnionChoice = WTD_CHOICE_FILE;
        data.Anonymous.pFile = &mut file_info;
        data.dwUIChoice = WTD_UI_NONE;
        data.fdwRevocationChecks = WTD_REVOKE_NONE;
        data.dwStateAction = 0;
        data.dwProvFlags = WTD_SAFER_FLAG | WTD_CACHE_ONLY_URL_RETRIEVAL;

        let action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        let status = WinVerifyTrust(HWND(0), &action, &mut data as *mut _ as *mut _);
        match status.0 as u32 {
            0 => Ok(true),
            TRUST_E_NOSIGNATURE => Ok(false),
            _ => Ok(false),
        }
    }
}

fn get_file_owner_name(path: &std::path::Path) -> Result<Option<String>> {
    let path_w: Vec<u16> = OsString::from(path.as_os_str()).encode_wide().chain(Some(0)).collect();
    let mut needed = 0u32;
    unsafe {
        let ok = GetFileSecurityW(PCWSTR(path_w.as_ptr()), OWNER_SECURITY_INFORMATION, None, 0, &mut needed);
        if ok.as_bool() || needed == 0 { return Ok(None); }
        let mut buf = vec![0u8; needed as usize];
        let ok2 = GetFileSecurityW(PCWSTR(path_w.as_ptr()), OWNER_SECURITY_INFORMATION, Some(buf.as_mut_ptr() as *mut _), needed, &mut needed);
        if !ok2.as_bool() { return Ok(None); }
        let mut owner_sid = std::ptr::null_mut();
        let mut owner_defaulted = BOOL(0);
        if !GetSecurityDescriptorOwner(buf.as_ptr() as *const _, &mut owner_sid, &mut owner_defaulted).as_bool() || owner_sid.is_null() {
            return Ok(None);
        }
        // Lookup account name
        let mut name = vec![0u16; 256];
        let mut cch_name = name.len() as u32;
        let mut domain = vec![0u16; 256];
        let mut cch_domain = domain.len() as u32;
        let mut use_val = 0u32;
        if !LookupAccountSidW(PCWSTR(std::ptr::null()), owner_sid, PWSTR(name.as_mut_ptr()), &mut cch_name, PWSTR(domain.as_mut_ptr()), &mut cch_domain, &mut use_val).as_bool() {
            return Ok(None);
        }
        name.truncate(cch_name as usize);
        domain.truncate(cch_domain as usize);
        let owner = format!("{}\\{}", widestr_to_string(&domain), widestr_to_string(&name));
        Ok(Some(owner))
    }
}


