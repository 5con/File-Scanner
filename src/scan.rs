use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use chrono::{DateTime, Local, TimeZone, Timelike};
use filetime::FileTime;
use globset::{Glob, GlobSet, GlobSetBuilder};
use humansize::{format_size, DECIMAL};
use infer::Infer;
use log::{info, warn};
use mime_guess::MimeGuess;
use quick_xml::de::from_str as xml_from_str;
use rayon::prelude::*;
use regex::Regex;
use sha2::{Digest, Sha256};
use walkdir::{DirEntry, WalkDir};

use crate::win;

#[derive(Debug, Clone)]
pub struct Finding {
    pub path: PathBuf,
    pub score: i32,
    pub reasons: Vec<String>,
    pub size: u64,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DriveSummary {
    pub root: PathBuf,
    pub fs_name: String,
    pub total_bytes: u64,
    pub free_bytes: u64,
}

pub fn run_scan_for_path(root: PathBuf, min_score: i32, max_findings: usize, json: bool, verify_signatures: bool) -> Result<()> {
    let summary = win::get_volume_summary(&root).unwrap_or(DriveSummary {
        root: root.clone(),
        fs_name: "unknown".to_string(),
        total_bytes: 0,
        free_bytes: 0,
    });
    print_summary(&summary);

    let findings = scan_path(&root, verify_signatures)?;
    report_findings(findings, min_score, max_findings, json);
    Ok(())
}

fn print_summary(s: &DriveSummary) {
    println!(
        "Drive: {}  FS: {}  Total: {}  Free: {}",
        s.root.display(),
        s.fs_name,
        format_size(s.total_bytes, DECIMAL),
        format_size(s.free_bytes, DECIMAL)
    );
}

pub fn report_findings(mut findings: Vec<Finding>, min_score: i32, max_findings: usize, json: bool) {
    findings.retain(|f| f.score >= min_score);
    findings.sort_by_key(|f| -(f.score as i64));
    let show = findings.iter().take(max_findings);

    println!("\nSuspicious files:");
    for f in show.clone() {
        println!(
            "[score {}] {}  size={}{}  reasons={}",
            f.score,
            f.path.display(),
            format_size(f.size, DECIMAL),
            f.sha256.as_ref().map(|h| format!("  hash={}", h)).unwrap_or_default(),
            f.reasons.join(" | ")
        );
    }
    if json {
        let json_val = serde_json::json!({
            "findings": findings
                .iter()
                .take(max_findings)
                .map(|f| serde_json::json!({
                    "path": f.path.display().to_string(),
                    "score": f.score,
                    "size": f.size,
                    "reasons": f.reasons,
                    "sha256": f.sha256,
                }))
                .collect::<Vec<_>>()
        });
        println!("{}", serde_json::to_string_pretty(&json_val).unwrap());
    }
}

pub fn scan_path(root: &Path, verify_signatures: bool) -> Result<Vec<Finding>> {
    let walker = WalkDir::new(root).follow_links(false).into_iter();
    let mut entries: Vec<PathBuf> = Vec::new();
    for e in walker {
        match e {
            Ok(de) => {
                if de.file_type().is_file() {
                    entries.push(de.path().to_path_buf());
                }
            }
            Err(err) => {
                warn!("walk err: {}", err);
            }
        }
    }

    let findings: Vec<Finding> = entries
        .par_iter()
        .filter_map(|path| analyze_file(path, verify_signatures).ok())
        .filter_map(|v| v)
        .collect();

    Ok(findings)
}

fn analyze_file(path: &Path, verify_signatures: bool) -> Result<Option<Finding>> {
    let md = fs::metadata(path).with_context(|| format!("stat {}", path.display()))?;
    let mut score = 0;
    let mut reasons = Vec::<String>::new();
    let file_size = md.len();

    // Heuristic: filename issues
    if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
        let lower = name.to_lowercase();
        let random_like = Regex::new(r"^[a-z0-9]{6,}\.(exe|dll|scr|bat)$").unwrap();
        let double_ext = Regex::new(r"\.(pdf|jpg|png|docx)\.(exe|scr|bat)$").unwrap();
        if random_like.is_match(&lower) {
            score += 2;
            reasons.push("random-looking filename".into());
        }
        if double_ext.is_match(&lower) {
            score += 3;
            reasons.push("double extension".into());
        }
        if lower == "svch0st.exe" || lower == "expl0rer.exe" {
            score += 4;
            reasons.push("mimics system file name".into());
        }
    }

    // Heuristic: size anomalies
    if let Some(ext) = path.extension().and_then(|s| s.to_str()).map(|s| s.to_lowercase()) {
        match ext.as_str() {
            "mp4" | "mkv" | "avi" | "mov" => {
                if file_size < 50 * 1024 { // very small
                    score += 3;
                    reasons.push("tiny video file".into());
                }
            }
            "docx" | "xlsx" | "pptx" => {
                if file_size > 200 * 1024 * 1024 {
                    score += 2;
                    reasons.push("huge office doc".into());
                }
            }
            _ => {}
        }
    }

    // Heuristic: MAC times
    let created = FileTime::from_creation_time(&md);
    let modified = FileTime::from_last_modification_time(&md);
    let accessed = FileTime::from_last_access_time(&md);
    if let (Some(c), m) = (created, modified) {
        // created very recent but modified long ago
        if c.unix_seconds() > m.unix_seconds() + 365 * 24 * 3600 {
            score += 2;
            reasons.push("creation newer than modification by >1y".into());
        }
    }
    let now = FileTime::now();
    for (label, t) in [("created", created), ("modified", Some(modified)), ("accessed", Some(accessed))] {
        if let Some(ts) = t {
            if ts.unix_seconds() as i64 > now.unix_seconds() as i64 + 3600 {
                score += 3;
                reasons.push(format!("{} time in the future", label));
            }
        }
    }
    // Unusual hours (2am-5am)
    if let Some(c) = created {
        let dt = Local.timestamp_opt(c.unix_seconds() as i64, 0).single();
        if let Some(dt) = dt {
            let h = dt.hour() as i32;
            if (2..=5).contains(&h) {
                score += 1;
                reasons.push("created at unusual hour (2-5am)".into());
            }
        }
    }

    // Heuristic: MIME vs extension
    let ext_guess = path.extension().and_then(|s| s.to_str()).map(|s| s.to_lowercase());
    let magic = sniff_magic(path).ok().flatten();
    if let (Some(ext), Some(magic_mime)) = (ext_guess.as_deref(), magic.as_deref()) {
        let expected = MimeGuess::from_ext(ext).first_raw();
        if let Some(exp) = expected {
            if !magic_mime.starts_with(exp.split('/').next().unwrap_or("")) {
                score += 3;
                reasons.push("file type mismatch (magic vs ext)".into());
            }
        }
    }

    // Heuristic: compressed archives often used for packing
    if matches_ext(path, &["zip", "rar", "7z"]) {
        score += 1;
        reasons.push("archive potentially used to pack payload".into());
    }

    // Windows-specific: hidden/system attributes and ADS
    match win::gather_windows_file_signals(path) {
        Ok(ws) => {
            if ws.is_hidden_or_system {
                score += 2;
                reasons.push("hidden/system attribute".into());
            }
            if ws.has_ads_streams {
                score += 4;
                reasons.push("NTFS ADS present".into());
            }
            if ws.owner_suspicious {
                score += 2;
                reasons.push("suspicious owner/ACL".into());
            }
            if ws.exe_unsigned_suspect {
                score += 3;
                reasons.push("unsigned executable".into());
            }
        }
        Err(e) => {
            // non-fatal
            warn!("win signals err {}: {}", path.display(), e);
        }
    }

    if verify_signatures && is_exec_like(path) {
        match win::verify_pe_signature(path) {
            Ok(true) => {
                // reduce suspicion if signed
                score -= 2;
                reasons.push("valid digital signature".into());
            }
            Ok(false) => {
                score += 3;
                reasons.push("invalid or missing digital signature".into());
            }
            Err(_) => {
                score += 1; // inconclusive
                reasons.push("signature check inconclusive".into());
            }
        }
    }

    // Location heuristics for executables
    if is_exec_like(path) {
        let s = path.to_string_lossy().to_lowercase();
        if s.contains(":\\users\\") && (s.contains("\\downloads\\") || s.contains("\\documents\\") || s.contains("\\appdata\\local\\temp\\") || s.contains("\\temp\\")) {
            score += 3;
            reasons.push("executable in user/temporary folder".into());
        }
    }

    // Embedded metadata signals
    analyze_embedded_metadata(path, &mut score, &mut reasons).ok();

    // Hash for high-risk files
    let sha256 = if score >= 5 || is_exec_like(path) { compute_sha256(path).ok().flatten() } else { None };

    if score > 0 {
        Ok(Some(Finding { path: path.to_path_buf(), score, reasons, size: file_size, sha256 }))
    } else {
        Ok(None)
    }
}

fn matches_ext(path: &Path, exts: &[&str]) -> bool {
    path.extension()
        .and_then(|s| s.to_str())
        .map(|e| exts.iter().any(|x| e.eq_ignore_ascii_case(x)))
        .unwrap_or(false)
}

fn sniff_magic(path: &Path) -> Result<Option<String>> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return Ok(None),
    };
    let mut buf = [0u8; 8192];
    let n = file.read(&mut buf).unwrap_or(0);
    if n == 0 { return Ok(None); }
    let info = Infer::new();
    if let Some(kind) = info.get(&buf[..n]) {
        return Ok(Some(kind.mime_type().to_string()));
    }
    Ok(None)
}

fn is_exec_like(path: &Path) -> bool {
    matches_ext(path, &["exe", "dll", "scr", "bat", "ps1"])
}

fn compute_sha256(path: &Path) -> Result<Option<String>> {
    let mut file = match File::open(path) { Ok(f) => f, Err(_) => return Ok(None) };
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = match file.read(&mut buf) { Ok(n) => n, Err(_) => return Ok(None) };
        if n == 0 { break; }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(Some(hex::encode(digest)))
}

fn analyze_embedded_metadata(path: &Path, score: &mut i32, reasons: &mut Vec<String>) -> Result<()> {
    if let Some(ext) = path.extension().and_then(|s| s.to_str()).map(|s| s.to_lowercase()) {
        match ext.as_str() {
            "jpg" | "jpeg" | "tiff" | "png" => {
                if let Ok(mut f) = File::open(path) {
                    let mut buf = Vec::new();
                    if f.read_to_end(&mut buf).is_ok() {
                        if let Ok(reader) = exif::Reader::new().read_raw(&buf) {
                            let has_gps = reader.get_field(exif::Tag::GPSLatitude, exif::In::PRIMARY).is_some();
                            if has_gps {
                                *score += 1;
                                reasons.push("image contains GPS EXIF tags".into());
                            }
                            let artist = reader.get_field(exif::Tag::Artist, exif::In::PRIMARY).and_then(|f| f.display_value().with_unit(&reader).to_string().into());
                            // If metadata entirely absent
                            if reader.fields().is_empty() {
                                *score += 1;
                                reasons.push("EXIF metadata stripped".into());
                            }
                        }
                    }
                }
            }
            "docx" | "pptx" | "xlsx" => {
                if let Ok(f) = File::open(path) {
                    if let Ok(mut zip) = zip::ZipArchive::new(f) {
                        if let Ok(mut core) = zip.by_name("docProps/core.xml") {
                            let mut s = String::new();
                            use std::io::Read as _;
                            if core.read_to_string(&mut s).is_ok() {
                                let has_creator = s.contains("<dc:creator>") || s.contains("<cp:lastModifiedBy>");
                                if !has_creator {
                                    *score += 1;
                                    reasons.push("Office core metadata missing (creator)".into());
                                }
                                // naive random-like author detection
                                let re = Regex::new(r"<dc:creator>[^<]{8,}</dc:creator>").unwrap();
                                if let Some(m) = re.find(&s) {
                                    let v = &s[m.start()+12..m.end()-13];
                                    if Regex::new(r"^[A-Za-z0-9_\-]{10,}$").unwrap().is_match(v) {
                                        *score += 1;
                                        reasons.push("Office author looks random".into());
                                    }
                                }
                            }
                        } else {
                            *score += 1;
                            reasons.push("Office metadata missing (no core.xml)".into());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}


