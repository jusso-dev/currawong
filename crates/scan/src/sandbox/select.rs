//! Which attachments go to the sandbox.
//!
//! The declared type and the file name are the sender's claims, so the first
//! bytes are looked at too. That is a prefix comparison, not parsing: parsing
//! untrusted content stays in the worker (ADR 0002).
use currawong_core::{
    config::{SandboxConfig, SandboxFileType},
    PartFlag, PartInfo,
};
use currawong_parser::filetype::file_extension;
use std::{collections::HashSet, io::Read, path::PathBuf};

const OFFICE: &[&str] = &[
    "doc", "docx", "docm", "dot", "dotx", "dotm", "xls", "xlsx", "xlsm", "xlsb", "xlt", "xltx",
    "xltm", "xlam", "xll", "ppt", "pptx", "pptm", "pps", "ppsx", "ppsm", "pot", "potx", "potm",
    "ppam", "rtf", "odt", "ods", "odp", "pub", "one", "iqy", "slk",
];
const EXECUTABLE: &[&str] = &[
    "exe",
    "scr",
    "dll",
    "com",
    "pif",
    "msi",
    "msp",
    "msix",
    "appx",
    "cpl",
    "sys",
    "ocx",
    "jar",
    "lnk",
    "application",
    "gadget",
];
const SCRIPT: &[&str] = &[
    "js", "jse", "vbs", "vbe", "wsf", "wsh", "hta", "ps1", "bat", "cmd", "msc", "reg", "sct",
    "chm", "py",
];
const ARCHIVE: &[&str] = &[
    "zip", "7z", "rar", "gz", "tgz", "tar", "bz2", "tbz2", "xz", "txz", "zst", "cab", "arj", "lzh",
    "ace", "iso", "img", "vhd", "vhdx", "udf",
];

/// A part worth detonating, still in the message's scratch directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Candidate {
    pub name: String,
    pub sha256: String,
    pub size: u64,
    pub path: PathBuf,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Selection {
    pub files: Vec<Candidate>,
    /// Over `max_file_bytes`.
    pub too_large: usize,
    /// Past `max_files_per_message`.
    pub over_limit: usize,
}

/// Each distinct file once.
pub(super) fn select(cfg: &SandboxConfig, parts: &[PartInfo]) -> Selection {
    let mut out = Selection::default();
    let mut seen = HashSet::new();
    for part in parts {
        let Some(path) = part.path.as_ref().map(PathBuf::from) else {
            continue;
        };
        let Some(kind) = file_type(part, &first_bytes(&path)) else {
            continue;
        };
        if part.size == 0 || !cfg.file_types.contains(&kind) || !seen.insert(&part.sha256) {
            continue;
        }
        if part.size > cfg.max_file_bytes {
            out.too_large += 1;
        } else if out.files.len() >= cfg.max_files_per_message {
            out.over_limit += 1;
        } else {
            out.files.push(Candidate {
                name: sample_name(part, kind),
                sha256: part.sha256.clone(),
                size: part.size,
                path,
            });
        }
    }
    out
}

fn first_bytes(path: &std::path::Path) -> Vec<u8> {
    let mut head = Vec::new();
    if let Ok(file) = std::fs::File::open(path) {
        let _ = file.take(1024).read_to_end(&mut head);
    }
    head
}

fn file_type(part: &PartInfo, head: &[u8]) -> Option<SandboxFileType> {
    let ext = part.filename.as_deref().and_then(file_extension);
    let ext = ext.as_deref().unwrap_or("");
    let declared = part.content_type.as_str();
    if head.starts_with(b"MZ")
        || head.starts_with(b"\x7fELF")
        || head.starts_with(&[0x4c, 0, 0, 0, 1, 0x14, 2, 0])
        || EXECUTABLE.contains(&ext)
    {
        return Some(SandboxFileType::Executable);
    }
    if SCRIPT.contains(&ext) {
        return Some(SandboxFileType::Script);
    }
    // Readers accept a PDF header anywhere in the first KiB.
    if head.windows(5).any(|window| window == b"%PDF-") || ext == "pdf" {
        return Some(SandboxFileType::Pdf);
    }
    let ole = head.starts_with(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
    // `vbaProject.bin` and embedded objects are pieces of a document that is
    // submitted whole. The name alone is the sender's to choose.
    if ole && part.flags.contains(&PartFlag::Embedded) {
        return None;
    }
    if ole
        || head.starts_with(b"{\\rt")
        || OFFICE.contains(&ext)
        || part.flags.contains(&PartFlag::HasMacro)
        || declared.starts_with("application/vnd.openxmlformats-officedocument")
        || declared.starts_with("application/vnd.ms-")
        || declared == "application/msword"
    {
        return Some(SandboxFileType::Office);
    }
    if head.starts_with(b"PK\x03\x04")
        || head.starts_with(b"7z\xbc\xaf\x27\x1c")
        || head.starts_with(b"Rar!\x1a\x07")
        || head.starts_with(&[0x1f, 0x8b])
        || head.starts_with(b"MSCF")
        || ARCHIVE.contains(&ext)
    {
        return Some(SandboxFileType::Archive);
    }
    // Blocked by extension in `scanner.blocked_extensions`, or found by type.
    part.flags
        .contains(&PartFlag::Executable)
        .then_some(SandboxFileType::Executable)
}

/// The last path component without control characters, always with an
/// extension the sandbox can go by.
fn sample_name(part: &PartInfo, kind: SandboxFileType) -> String {
    let name = part.filename.as_deref().unwrap_or("");
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let clean: String = base
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '"' | '<' | '>' | ':' | '|' | '?' | '*'))
        .collect();
    let clean = clean.trim_end_matches(['.', ' ']);
    if let Some(ext) = file_extension(clean) {
        // Cut the stem, not the extension.
        let stem = clean[..clean.rfind('.').unwrap_or(clean.len())].trim();
        let stem: String = stem.chars().take(80).collect();
        let ext: String = ext.chars().take(16).collect();
        return format!("{}.{ext}", if stem.is_empty() { "file" } else { &stem });
    }
    let ext = match kind {
        SandboxFileType::Office => "doc",
        SandboxFileType::Pdf => "pdf",
        SandboxFileType::Executable => "exe",
        SandboxFileType::Script => "js",
        SandboxFileType::Archive => "zip",
    };
    let stem: String = clean.chars().take(80).collect();
    format!("{}.{ext}", if stem.is_empty() { "file" } else { &stem })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn part(
        dir: &std::path::Path,
        name: Option<&str>,
        declared: &str,
        bytes: &[u8],
        flags: &[PartFlag],
    ) -> PartInfo {
        let sha256 = currawong_parser::filetype::sha256(bytes);
        let path = dir.join(&sha256);
        std::fs::write(&path, bytes).unwrap();
        PartInfo {
            content_type: declared.into(),
            filename: name.map(str::to_string),
            size: bytes.len() as u64,
            sha256,
            flags: flags.to_vec(),
            path: Some(path.to_string_lossy().into_owned()),
        }
    }

    #[test]
    fn sandbox_picks_files_by_content_as_well_as_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let kind = |name: Option<&str>, declared: &str, bytes: &[u8]| {
            file_type(&part(dir.path(), name, declared, bytes, &[]), bytes)
        };
        use SandboxFileType::*;
        const OLE: &[u8] = &[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1, 1];
        for (name, declared, bytes, expected) in [
            (
                Some("a.docx"),
                "text/plain",
                &b"PK\x03\x04"[..],
                Some(Office),
            ),
            (Some("notes.txt"), "text/plain", OLE, Some(Office)),
            (Some("word/vbaProject.bin"), "", OLE, Some(Office)),
            (Some("invoice.bin"), "", OLE, Some(Office)),
            (Some("a.txt"), "text/plain", b"junk\n%PDF-1.7", Some(Pdf)),
            (None, "image/png", b"MZ\x90", Some(Executable)),
            (Some("run.JS."), "text/plain", b"x", Some(Script)),
            (Some("a.dat"), "", b"PK\x03\x04", Some(Archive)),
            (Some("a.zip"), "", b"not really", Some(Archive)),
            (None, "text/plain", b"hello", None),
            (Some("photo.jpg"), "image/jpeg", b"\xff\xd8\xff", None),
        ] {
            assert_eq!(kind(name, declared, bytes), expected, "{name:?} {declared}");
        }
        let name = Some("word/vbaProject.bin");
        let piece = part(dir.path(), name, "", OLE, &[PartFlag::Embedded]);
        assert_eq!(file_type(&piece, OLE), None);
    }

    #[test]
    fn sandbox_selection_honours_types_size_and_count() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = SandboxConfig {
            file_types: vec![SandboxFileType::Pdf],
            max_file_bytes: 20,
            max_files_per_message: 2,
            ..SandboxConfig::default()
        };
        let pdf = |text: &str| {
            let bytes = format!("%PDF-1.7 {text}");
            part(dir.path(), Some("a.pdf"), "", bytes.as_bytes(), &[])
        };
        let parts = [
            pdf("one"),
            pdf("one"),
            part(dir.path(), Some("a.exe"), "", b"MZ", &[]),
            pdf("far too long for this"),
            pdf("two"),
            pdf("three"),
        ];
        let picked = select(&cfg, &parts);
        assert_eq!(picked.files.len(), 2);
        assert_eq!((picked.too_large, picked.over_limit), (1, 1));
    }

    #[test]
    fn sandbox_names_are_safe_and_keep_their_extension() {
        let dir = tempfile::tempdir().unwrap();
        let name =
            |name: Option<&str>, kind| sample_name(&part(dir.path(), name, "", b"x", &[]), kind);
        let office = SandboxFileType::Office;
        assert_eq!(name(Some("../../etc/in\"v\r\n.docm"), office), "inv.docm");
        assert_eq!(name(None, SandboxFileType::Pdf), "file.pdf");
        assert_eq!(name(Some("invoice"), office), "invoice.doc");
        let long = name(Some(&format!("{}.docx", "é".repeat(500))), office);
        assert!(
            long.ends_with(".docx") && long.chars().count() <= 100,
            "{long}"
        );
    }
}
