use byteorder::{ByteOrder, LittleEndian};
use flate2::read::DeflateDecoder;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, File},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, OnceLock, RwLock,
    },
};
use vicerpf_core::{
    exe::Exe,
    names::Names,
    rpf::{Archive as GameArchive, COL_NAME},
    write::{
        self, Change as Rpf9Change, Deletion as Rpf9Deletion, EntryEdit as Rpf9EntryEdit,
        FileChange as Rpf9FileChange, Rename as Rpf9Rename,
    },
};

const HEADER_LEN: usize = 16;
const SECTOR_SIZE: u64 = 512;
const MAX_TOC_BYTES: usize = 64 * 1024 * 1024;
const CARVE_SCAN_LIMIT: u64 = 64 * 1024 * 1024;
const CARVE_CHUNK_BYTES: usize = 8 * 1024 * 1024;
const MAX_SLICE_BYTES: usize = 64 * 1024 * 1024;
const MAX_IN_MEMORY_EDIT_BYTES: u64 = 64 * 1024 * 1024;
const CUSTOM_MARKER: &[u8; 4] = b"R9ST";
static TEMP_OUTPUT_ID: AtomicU64 = AtomicU64::new(0);
static NESTED_TEMP_ID: AtomicU64 = AtomicU64::new(0);
const MAX_NESTED_ARCHIVE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_RPF9_PREVIEW_BYTES: u64 = 64 * 1024 * 1024;
const MAX_RPF9_EXTRACT_BYTES: u64 = 256 * 1024 * 1024;
const MAX_NAMES_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MAX_NAMES_TEXT_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Default)]
struct Rpf9Runtime {
    executable_path: Option<PathBuf>,
    executable: Option<Arc<Exe>>,
    names_file_path: Option<PathBuf>,
    names_preloaded: bool,
    names: Arc<Names>,
}

struct Rpf9Session {
    executable: Arc<Exe>,
    archive: GameArchive,
    entry_paths: Vec<String>,
    rename_allowed: Vec<bool>,
}

static RPF9_RUNTIME: OnceLock<RwLock<Rpf9Runtime>> = OnceLock::new();
static RPF9_ARCHIVES: OnceLock<Mutex<HashMap<String, Arc<Rpf9Session>>>> = OnceLock::new();

fn rpf9_runtime() -> &'static RwLock<Rpf9Runtime> {
    RPF9_RUNTIME.get_or_init(|| RwLock::new(Rpf9Runtime::default()))
}

fn rpf9_archives() -> &'static Mutex<HashMap<String, Arc<Rpf9Session>>> {
    RPF9_ARCHIVES.get_or_init(|| Mutex::new(HashMap::new()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveEntry {
    pub path: String,
    pub name: String,
    pub kind: String,
    pub size: u64,
    pub offset: u64,
    #[serde(default)]
    pub encoding: Option<String>,
    #[serde(default)]
    pub stored_size: Option<u64>,
    #[serde(default)]
    pub entry_type: Option<String>,
    #[serde(default)]
    pub resource_system_flags: Option<u32>,
    #[serde(default)]
    pub resource_graphics_flags: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveInfo {
    pub path: String,
    pub version: String,
    pub detected_magic: String,
    pub raw_container: bool,
    #[serde(default)]
    pub read_only: bool,
    pub entry_count: u32,
    pub toc_size: u32,
    pub toc_status: String,
    pub entropy: f64,
    pub file_size: u64,
    pub entries: Vec<ArchiveEntry>,
    pub signatures: Vec<SignatureHit>,
    pub format_note: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureHit {
    pub offset: u64,
    pub signature: String,
}

fn auto_load_project_executable() -> Result<(), String> {
    if rpf9_runtime()
        .read()
        .map_err(|_| "RPF9 configuration is unavailable".to_owned())?
        .executable
        .is_some()
    {
        return Ok(());
    }
    let mut candidates = Vec::new();
    if let Ok(directory) = std::env::current_dir() {
        candidates.extend(
            directory
                .ancestors()
                .map(|ancestor| ancestor.join("game_scarlett_master.exe")),
        );
    }
    if let Ok(executable) = std::env::current_exe() {
        if let Some(directory) = executable.parent() {
            candidates.extend(
                directory
                    .ancestors()
                    .map(|ancestor| ancestor.join("game_scarlett_master.exe")),
            );
        }
    }
    let mut seen = HashSet::new();
    candidates.retain(|path| seen.insert(path.clone()));
    for path in candidates {
        if path.is_file() {
            set_rpf9_executable(path.to_string_lossy().into_owned())?;
            break;
        }
    }
    Ok(())
}

pub fn set_rpf9_executable(path: String) -> Result<String, String> {
    let executable_path = PathBuf::from(&path);
    let metadata = fs::metadata(&executable_path)
        .map_err(|e| format!("Could not inspect game executable {path}: {e}"))?;
    if metadata.len() == 0 || metadata.len() > 4 * 1024 * 1024 * 1024 {
        return Err(
            "The selected game executable is empty or exceeds the 4 GiB safety limit.".into(),
        );
    }
    let executable =
        Arc::new(Exe::load(&executable_path).map_err(|e| {
            format!("Could not load RPF9 keys from the selected executable: {e:#}")
        })?);
    let should_load_local_names = {
        let runtime = rpf9_runtime()
            .read()
            .map_err(|_| "RPF9 configuration is unavailable".to_owned())?;
        runtime.names_file_path.is_none() && !runtime.names_preloaded
    };
    let bundled_names = if should_load_local_names {
        Some(Arc::new(load_bundled_rpf9_names()?))
    } else {
        None
    };
    let mut runtime = rpf9_runtime()
        .write()
        .map_err(|_| "RPF9 configuration is unavailable".to_owned())?;
    runtime.executable_path = Some(executable_path.clone());
    runtime.executable = Some(executable);
    if let Some(names) = bundled_names {
        runtime.names = names;
        runtime.names_preloaded = true;
    }
    // Open archive sessions retain the executable snapshot used to decode them; preserve those
    // sessions so nested views remain readable while newly opened archives use the new executable.
    drop(runtime);
    Ok(executable_path.to_string_lossy().into_owned())
}

fn names_candidate(line: &str) -> Option<&str> {
    let line = line.trim().trim_start_matches('\u{feff}');
    if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
        return None;
    }
    let candidate = if let Some((name, _source)) = line.split_once('\t') {
        name.trim()
    } else if line.starts_with("0x") {
        line.split_once(char::is_whitespace)
            .map_or(line, |(_, name)| name.trim())
    } else {
        line
    };
    (!candidate.is_empty()).then_some(candidate)
}

fn load_rpf9_names_file(path: &Path) -> Result<Names, String> {
    let metadata = fs::metadata(path)
        .map_err(|e| format!("Could not inspect names file {}: {e}", path.display()))?;
    if metadata.len() > MAX_NAMES_FILE_BYTES {
        return Err("The names file exceeds the 64 MiB compressed/input safety limit.".into());
    }
    let file = File::open(path)
        .map_err(|e| format!("Could not open names file {}: {e}", path.display()))?;
    let mut text_bytes = Vec::new();
    let bounded = if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("gz"))
    {
        flate2::read::GzDecoder::new(file)
            .take(MAX_NAMES_TEXT_BYTES + 1)
            .read_to_end(&mut text_bytes)
    } else {
        file.take(MAX_NAMES_TEXT_BYTES + 1)
            .read_to_end(&mut text_bytes)
    };
    bounded.map_err(|e| format!("Could not read names file {}: {e}", path.display()))?;
    if text_bytes.len() as u64 > MAX_NAMES_TEXT_BYTES {
        return Err("The names list expands beyond the 256 MiB safety limit.".into());
    }
    names_from_text(text_bytes)
}

fn load_bundled_rpf9_names() -> Result<Names, String> {
    let compressed = include_bytes!("../resources/viceviewer_names.txt.gz");
    let mut text_bytes = Vec::new();
    flate2::read::GzDecoder::new(&compressed[..])
        .take(MAX_NAMES_TEXT_BYTES + 1)
        .read_to_end(&mut text_bytes)
        .map_err(|e| format!("Could not decompress the bundled names list: {e}"))?;
    if text_bytes.len() as u64 > MAX_NAMES_TEXT_BYTES {
        return Err("The bundled names list exceeds the 256 MiB safety limit.".into());
    }
    names_from_text(text_bytes)
}

fn names_from_text(text_bytes: Vec<u8>) -> Result<Names, String> {
    let text =
        String::from_utf8(text_bytes).map_err(|e| format!("Names file is not UTF-8 text: {e}"))?;
    let mut names = Names::default();
    for line in text.lines() {
        if let Some(candidate) = names_candidate(line) {
            vicerpf_core::names::variants(candidate, |variant| {
                names.add(variant);
            });
        }
    }
    Ok(names)
}

pub fn set_rpf9_names_file(path: String) -> Result<usize, String> {
    let names_path = PathBuf::from(&path);
    let names = Arc::new(load_rpf9_names_file(&names_path)?);
    let count = names.len();
    let mut runtime = rpf9_runtime()
        .write()
        .map_err(|_| "RPF9 configuration is unavailable".to_owned())?;
    runtime.names = names;
    runtime.names_file_path = Some(names_path);
    runtime.names_preloaded = true;
    // Names are resolved when an archive is opened; existing sessions remain valid snapshots.
    drop(runtime);
    Ok(count)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchOp {
    pub op: String,
    pub path: String,
    #[serde(default)]
    pub new_path: Option<String>,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub bytes: Option<Vec<u8>>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub disk_path: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct TocDocument {
    format: String,
    entries: Vec<ArchiveEntry>,
}

fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for byte in data {
        counts[*byte as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|n| **n > 0)
        .map(|n| {
            let p = *n as f64 / len;
            -p * p.log2()
        })
        .sum()
}

fn magic_version(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 4 {
        return None;
    }
    // Normal printable magic: RPF0 .. RPF9.
    if &bytes[..3] == b"RPF" && (b'0'..=b'9').contains(&bytes[3]) {
        return Some(format!("RPF{}", bytes[3] as char));
    }
    // Reversed / big-endian console spelling: 0FPR .. 9FPR.
    if &bytes[1..] == b"FPR" && (b'0'..=b'9').contains(&bytes[0]) {
        return Some(format!("RPF{}", bytes[0] as char));
    }
    None
}

fn has_reversed_console_magic(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && (b'0'..=b'9').contains(&bytes[0]) && &bytes[1..4] == b"FPR"
}

fn scan_header_signature(bytes: &[u8]) -> Option<(usize, String)> {
    let scan_len = bytes.len().min(4096);
    (0..scan_len.saturating_sub(3)).find_map(|offset| {
        magic_version(&bytes[offset..offset + 4]).map(|version| (offset, version))
    })
}

fn format_magic(bytes: &[u8]) -> String {
    bytes
        .iter()
        .take(4)
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn raw_payload_entry(file_size: u64) -> ArchiveEntry {
    ArchiveEntry {
        path: "Raw Archive Payload (Full File)".into(),
        name: "Raw Archive Payload (Full File)".into(),
        kind: "raw".into(),
        size: file_size,
        offset: 0,
        encoding: None,
        stored_size: None,
        entry_type: None,
        resource_system_flags: None,
        resource_graphics_flags: None,
    }
}

fn raw_container_entries(file_size: u64, signatures: Vec<SignatureHit>) -> Vec<ArchiveEntry> {
    let mut entries = Vec::with_capacity(signatures.len() + 1);
    entries.push(raw_payload_entry(file_size));
    for (index, hit) in signatures.iter().enumerate() {
        let next_offset = signatures
            .get(index + 1)
            .map_or(file_size, |next| next.offset)
            .min(hit.offset.saturating_add(64 * 1024 * 1024));
        if hit.offset >= file_size || next_offset <= hit.offset {
            continue;
        }
        let name = format!("{} @ 0x{:X}", hit.signature, hit.offset);
        entries.push(ArchiveEntry {
            path: format!("Carved/{name}"),
            name,
            kind: "carved".into(),
            size: next_offset - hit.offset,
            offset: hit.offset,
            encoding: None,
            stored_size: None,
            entry_type: None,
            resource_system_flags: None,
            resource_graphics_flags: None,
        });
    }
    entries
}

fn parse_custom_toc(
    bytes: &[u8],
    count: u32,
    toc_size: u32,
    file_size: u64,
) -> Result<Vec<ArchiveEntry>, String> {
    let end = HEADER_LEN
        .checked_add(toc_size as usize)
        .ok_or("TOC size overflow")?;
    if end > bytes.len() {
        return Err(format!(
            "TOC extends past end of file ({} > {})",
            end,
            bytes.len()
        ));
    }
    let doc: TocDocument = serde_json::from_slice(&bytes[HEADER_LEN..end])
        .map_err(|e| format!("Recognized RPF9 Studio TOC but could not parse it: {e}"))?;
    if doc.format != "rpf9-studio/1" {
        return Err("Unsupported RPF9 Studio TOC revision.".into());
    }
    if doc.entries.len() != count as usize {
        return Err(format!(
            "TOC count mismatch: header says {count}, table has {}",
            doc.entries.len()
        ));
    }
    let mut paths = HashSet::new();
    let data_start = align_sector(end as u64);
    for entry in &doc.entries {
        let normalized = normalize_archive_path(&entry.path)?;
        if normalized != entry.path || !paths.insert(normalized.to_lowercase()) {
            return Err(format!(
                "Invalid or duplicate archive path '{}'",
                entry.path
            ));
        }
        let end = entry
            .offset
            .checked_add(entry.size)
            .ok_or("Entry range overflow")?;
        if entry.offset < data_start || end > file_size {
            return Err(format!(
                "Entry '{}' points outside the archive payload region",
                entry.path
            ));
        }
    }
    Ok(doc.entries)
}

fn read_u24_le(bytes: &[u8]) -> u32 {
    bytes[0] as u32 | (bytes[1] as u32) << 8 | (bytes[2] as u32) << 16
}

fn parse_rpf7_toc(
    bytes: &[u8],
    entry_count: u32,
    names_length: usize,
    file_size: u64,
) -> Result<(Vec<ArchiveEntry>, String), String> {
    let table_bytes = (entry_count as usize)
        .checked_mul(16)
        .ok_or("RPF7 entry table size overflow")?;
    let names_start = HEADER_LEN
        .checked_add(table_bytes)
        .ok_or("RPF7 name table offset overflow")?;
    let names_end = names_start
        .checked_add(names_length)
        .ok_or("RPF7 name table size overflow")?;
    if names_end > bytes.len() {
        return Err("RPF7 table of contents is truncated.".into());
    }
    let cipher = LittleEndian::read_u32(&bytes[12..16]);
    if cipher != 0 && cipher != 0x4E45_504F {
        return Err(format!("RPF7 table uses unsupported encryption 0x{cipher:08X}. Directory names cannot be decoded without the game key."));
    }
    let names = &bytes[names_start..names_end];
    let mut rows = Vec::with_capacity(entry_count as usize);
    let mut directories = Vec::new();
    for index in 0..entry_count as usize {
        let at = HEADER_LEN + index * 16;
        let row = &bytes[at..at + 16];
        let second = LittleEndian::read_u32(&row[4..8]);
        if second == 0x7FFF_FF00 {
            let name_offset = LittleEndian::read_u32(&row[..4]) as usize;
            let first = LittleEndian::read_u32(&row[8..12]) as usize;
            let count = LittleEndian::read_u32(&row[12..16]) as usize;
            if first
                .checked_add(count)
                .is_none_or(|end| end > entry_count as usize)
            {
                return Err(format!(
                    "RPF7 directory entry {index} has an invalid child range."
                ));
            }
            directories.push((index, name_offset, first, count));
            rows.push((
                index,
                "folder".to_owned(),
                name_offset,
                0u64,
                0u64,
                None,
                None,
            ));
        } else {
            let name_offset = u16::from_le_bytes([row[0], row[1]]) as usize;
            let stored_size = read_u24_le(&row[2..5]) as u64;
            let block = read_u24_le(&row[5..8]) as u64 & 0x7F_FFFF;
            let offset = block
                .checked_mul(SECTOR_SIZE)
                .ok_or("RPF7 file offset overflow")?;
            let resource = second & 0x8000_0000 != 0;
            let (kind, size, encoding, sys, _gfx) = if resource {
                let sys = LittleEndian::read_u32(&row[8..12]);
                let gfx = LittleEndian::read_u32(&row[12..16]);
                let stored = stored_size;
                ("resource", stored, None, Some(sys), Some(gfx))
            } else {
                let unpacked = LittleEndian::read_u32(&row[8..12]) as u64;
                let flags = LittleEndian::read_u32(&row[12..16]);
                let encoding = if stored_size > 0 {
                    Some(if flags == 0 {
                        "deflate".to_owned()
                    } else {
                        "encrypted".to_owned()
                    })
                } else {
                    None
                };
                ("file", unpacked, encoding, None, None)
            };
            let data_size = if resource {
                size
            } else if stored_size > 0 {
                stored_size
            } else {
                size
            };
            if offset
                .checked_add(data_size)
                .is_none_or(|end| end > file_size)
            {
                return Err(format!("RPF7 entry {index} points outside the archive (offset 0x{offset:X}, size {data_size})."));
            }
            rows.push((
                index,
                kind.to_owned(),
                name_offset,
                size,
                offset,
                encoding,
                if resource {
                    Some(sys.unwrap_or_default())
                } else {
                    None
                },
            ));
        }
    }
    let mut paths = vec![String::new(); entry_count as usize];
    let mut visited = HashSet::new();
    if entry_count > 0 {
        let mut stack = vec![(0usize, String::new())];
        while let Some((dir_index, parent)) = stack.pop() {
            if !visited.insert(dir_index) {
                return Err("RPF7 directory table contains a cycle.".into());
            }
            let (_, _, first, count) = directories
                .iter()
                .find(|(index, _, _, _)| *index == dir_index)
                .copied()
                .ok_or("RPF7 root/directory entry is invalid.")?;
            for child_index in (first..first + count).rev() {
                if child_index == dir_index {
                    continue;
                }
                let row = rows
                    .get(child_index)
                    .ok_or("RPF7 directory child index is invalid")?;
                let name_start = row.2;
                let name = names
                    .get(name_start..)
                    .and_then(|tail| tail.split(|byte| *byte == 0).next())
                    .ok_or("RPF7 entry has an invalid name offset")?;
                let name = String::from_utf8_lossy(name).into_owned();
                if name.is_empty()
                    || name == "."
                    || name == ".."
                    || name.contains('/')
                    || name.contains('\\')
                    || name.chars().any(|ch| ch.is_control() || ch == ':')
                {
                    return Err(format!("RPF7 entry {child_index} contains an unsafe name."));
                }
                let path = if parent.is_empty() {
                    name
                } else {
                    format!("{parent}/{name}")
                };
                if !paths[child_index].is_empty() {
                    return Err(format!(
                        "RPF7 entry {child_index} is referenced by multiple directories."
                    ));
                }
                paths[child_index] = path.clone();
                if row.1 == "folder" {
                    stack.push((child_index, path));
                }
            }
        }
    }
    let mut entries = Vec::new();
    for (index, kind, _, size, offset, encoding, _flags) in rows {
        if index == 0 || paths[index].is_empty() {
            continue;
        }
        let row = &bytes[HEADER_LEN + index * 16..HEADER_LEN + (index + 1) * 16];
        let resource = kind == "resource";
        let stored = read_u24_le(&row[2..5]) as u64;
        entries.push(ArchiveEntry {
            name: paths[index]
                .rsplit('/')
                .next()
                .unwrap_or(&paths[index])
                .to_owned(),
            path: paths[index].clone(),
            kind: kind.clone(),
            size,
            offset,
            encoding,
            stored_size: if kind == "folder" || (!resource && stored == 0) {
                None
            } else {
                Some(stored)
            },
            entry_type: Some(kind),
            resource_system_flags: if resource {
                Some(LittleEndian::read_u32(&row[8..12]))
            } else {
                None
            },
            resource_graphics_flags: if resource {
                Some(LittleEndian::read_u32(&row[12..16]))
            } else {
                None
            },
        });
    }
    Ok((entries, "OPEN".into()))
}

fn find_signatures_in_file(file: &mut File, file_size: u64) -> Result<Vec<SignatureHit>, String> {
    const SIGNATURES: &[(&[u8], &str)] = &[
        (b"RPF0", "RPF0"),
        (b"RPF1", "RPF1"),
        (b"RPF2", "RPF2"),
        (b"RPF3", "RPF3"),
        (b"RPF4", "RPF4"),
        (b"RPF5", "RPF5"),
        (b"RPF6", "RPF6"),
        (b"RPF7", "RPF7"),
        (b"RPF8", "RPF8"),
        (b"RPF9", "RPF9"),
        (b"0FPR", "RPF0 (reversed)"),
        (b"1FPR", "RPF1 (reversed)"),
        (b"2FPR", "RPF2 (reversed)"),
        (b"3FPR", "RPF3 (reversed)"),
        (b"4FPR", "RPF4 (reversed)"),
        (b"5FPR", "RPF5 (reversed)"),
        (b"6FPR", "RPF6 (reversed)"),
        (b"7FPR", "RPF7 (reversed)"),
        (b"8FPR", "RPF8 (reversed)"),
        (b"9FPR", "RPF9 (reversed)"),
        (b"PSIN", "PSIN"),
        (b"TTPF", "TTPF"),
        (b"DDS ", "DDS texture"),
        (b"RIFF", "RIFF/WAV"),
        (b"OggS", "Ogg audio"),
        (b"RSC7", "RSC7 resource"),
        (b"RSC8", "RSC8 resource"),
        (b"RSC9", "RSC9 resource"),
        (b"<?xml", "XML"),
        (b"{\"", "JSON object"),
        (b"[\"", "JSON array"),
    ];
    let scan_limit = file_size.min(CARVE_SCAN_LIMIT);
    file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut hits = Vec::new();
    let chunk_bytes = CARVE_CHUNK_BYTES.min(CARVE_SCAN_LIMIT as usize);
    let mut buffer = vec![0u8; chunk_bytes + 16];
    let mut carry = Vec::new();
    let mut base_offset = 0u64;
    while base_offset < scan_limit && hits.len() < 10_000 {
        let wanted = (scan_limit - base_offset).min(chunk_bytes as u64) as usize;
        file.read_exact(&mut buffer[..wanted])
            .map_err(|e| format!("Could not read archive for signature scan: {e}"))?;
        let mut scan = Vec::with_capacity(carry.len() + wanted);
        scan.extend_from_slice(&carry);
        scan.extend_from_slice(&buffer[..wanted]);
        let scan_base = base_offset.saturating_sub(carry.len() as u64);
        let owned_end = base_offset + wanted as u64;
        for i in 0..scan.len() {
            let absolute = scan_base + i as u64;
            if absolute >= owned_end || hits.len() >= 10_000 {
                break;
            }
            if !matches!(
                scan[i],
                b'R' | b'0'..=b'9' | b'P' | b'T' | b'D' | b'O' | b'<' | b'{' | b'['
            ) {
                continue;
            }
            if let Some((_, label)) = SIGNATURES.iter().find(|(needle, _)| {
                i + needle.len() <= scan.len() && &scan[i..i + needle.len()] == *needle
            }) {
                hits.push(SignatureHit {
                    offset: absolute,
                    signature: (*label).to_owned(),
                });
            }
        }
        let keep = scan.len().min(15);
        carry.clear();
        carry.extend_from_slice(&scan[scan.len() - keep..]);
        base_offset = owned_end;
    }
    Ok(hits)
}

fn raw_rpf9_info(
    file: &mut File,
    path: String,
    file_size: u64,
    detected_magic: String,
    status: &str,
    note: String,
) -> Result<ArchiveInfo, String> {
    let signatures = find_signatures_in_file(file, file_size)?;
    let entries = raw_container_entries(file_size, signatures.clone());
    Ok(ArchiveInfo {
        path,
        version: "RPF9".into(),
        detected_magic,
        raw_container: true,
        read_only: true,
        entry_count: entries.len() as u32,
        toc_size: 0,
        toc_status: status.to_owned(),
        entropy: 0.0,
        file_size,
        entries,
        signatures,
        format_note: note,
    })
}

fn game_entry_path(
    index: usize,
    name_hash: u64,
    has_name_column: bool,
    entry_type: Option<u8>,
    executable: &Exe,
    names: &Names,
) -> (String, bool) {
    let named = has_name_column
        .then(|| names.get(name_hash))
        .flatten()
        .map(str::to_owned);
    let mut path = named.clone().unwrap_or_else(|| {
        if has_name_column {
            format!("{name_hash:016x}")
        } else {
            format!("entry_{index:08}")
        }
    });
    if let Some(extension) = entry_type.and_then(|kind| executable.ext(kind)) {
        path.push('.');
        path.push_str(extension);
    }
    if normalize_archive_path(&path).is_err() {
        path = if has_name_column {
            format!("{name_hash:016x}")
        } else {
            format!("entry_{index:08}")
        };
        if let Some(extension) = entry_type.and_then(|kind| executable.ext(kind)) {
            path.push('.');
            path.push_str(extension);
        }
        return (path, false);
    }
    (path, named.is_some())
}

fn open_rpf9_archive(
    file: &mut File,
    path: String,
    file_size: u64,
    detected_magic: String,
    prefix: &[u8],
) -> Result<ArchiveInfo, String> {
    let (executable, names, executable_path) = {
        let runtime = rpf9_runtime()
            .read()
            .map_err(|_| "RPF9 configuration is unavailable".to_owned())?;
        (
            runtime.executable.clone(),
            runtime.names.clone(),
            runtime.executable_path.clone(),
        )
    };
    let Some(executable) = executable else {
        return raw_rpf9_info(
            file,
            path,
            file_size,
            detected_magic,
            "KEY REQUIRED",
            "This is a reversed-magic GTA VI RPF9 archive. Select the matching game_scarlett_master.exe to derive its keys locally; no keys are bundled. The current view contains only raw payload/signature offsets, not decoded archive entries.".into(),
        );
    };
    if prefix.len() < 0x40 {
        return raw_rpf9_info(
            file,
            path,
            file_size,
            detected_magic,
            "UNKNOWN",
            "The reversed-magic RPF9 header is truncated; the TOC was not decoded.".into(),
        );
    }
    let toc_size = LittleEndian::read_u32(&prefix[4..8]);
    let header_entries = LittleEndian::read_u32(&prefix[0x24..0x28]);
    if toc_size < 0x40
        || toc_size as usize > MAX_TOC_BYTES
        || toc_size as u64 > file_size
        || header_entries > 2_000_000
    {
        return raw_rpf9_info(
            file,
            path,
            file_size,
            detected_magic,
            "UNKNOWN",
            format!("RPF9 TOC dimensions exceed safety limits (TOC {toc_size} bytes, {header_entries} entries); nothing was decrypted."),
        );
    }

    let game_archive = match GameArchive::open(&executable, Path::new(&path)) {
        Ok(archive) => archive,
        Err(error) => {
            let status = if prefix.get(0x2E).is_some_and(|cipher| *cipher != 0) {
                "ENCRYPTED"
            } else {
                "UNKNOWN"
            };
            return raw_rpf9_info(
                file,
                path,
                file_size,
                detected_magic,
                status,
                format!("The RPF9 TOC could not be decoded with the selected executable: {error:#}. Raw payload/signature offsets remain available; no folder tree was inferred."),
            );
        }
    };
    if game_archive.entries.len() > 2_000_000 || game_archive.entries.len() as u32 != header_entries
    {
        return raw_rpf9_info(
            file,
            path,
            file_size,
            detected_magic,
            "UNKNOWN",
            "Decoded RPF9 entry count does not match the bounded header count; the TOC was not exposed.".into(),
        );
    }

    let has_name_column = game_archive
        .columns
        .iter()
        .any(|(hash, _, _)| *hash == COL_NAME);
    let mut entries = Vec::with_capacity(game_archive.entries.len());
    let mut paths = HashSet::new();
    let mut rename_allowed = Vec::with_capacity(game_archive.entries.len());
    let mut named_count = 0usize;
    for (index, entry) in game_archive.entries.iter().enumerate() {
        let end = entry
            .offset
            .checked_add(entry.stored)
            .ok_or_else(|| format!("RPF9 entry {index} range overflows"))?;
        if end > game_archive.len {
            return raw_rpf9_info(
                file,
                path,
                file_size,
                detected_magic,
                "UNKNOWN",
                format!("Decoded RPF9 entry {index} points outside the archive; the table was not exposed."),
            );
        }
        let (mut entry_path, named) = game_entry_path(
            index,
            entry.name,
            has_name_column,
            entry.ty,
            &executable,
            &names,
        );
        if named {
            named_count += 1;
        }
        let mut path_is_unique_name = named;
        if !paths.insert(entry_path.to_ascii_lowercase()) {
            path_is_unique_name = false;
            let (parent, leaf) = entry_path
                .rsplit_once('/')
                .map_or((None, entry_path.as_str()), |(parent, leaf)| {
                    (Some(parent), leaf)
                });
            let unique_leaf = format!("{leaf}.entry_{index:08}");
            entry_path = parent.map_or(unique_leaf.clone(), |parent| {
                format!("{parent}/{unique_leaf}")
            });
            paths.insert(entry_path.to_ascii_lowercase());
        }
        let name = entry_path
            .rsplit('/')
            .next()
            .unwrap_or(&entry_path)
            .to_owned();
        rename_allowed.push(path_is_unique_name);
        let is_archive = entry.ty == Some(0) || game_archive.is_archive(entry);
        entries.push(ArchiveEntry {
            path: entry_path,
            name,
            kind: if is_archive {
                "archive".into()
            } else if entry.virt > 0 {
                "resource".into()
            } else {
                "file".into()
            },
            size: entry.size,
            offset: entry.offset,
            encoding: Some("rpf9".into()),
            stored_size: Some(entry.stored),
            entry_type: entry
                .ty
                .and_then(|kind| executable.ext(kind).map(str::to_owned))
                .or_else(|| entry.ty.map(|kind| format!("type 0x{kind:02x}"))),
            resource_system_flags: None,
            resource_graphics_flags: None,
        });
    }
    let entry_count = entries.len() as u32;
    let unresolved = entries.len().saturating_sub(named_count);
    let entry_paths: Vec<String> = entries.iter().map(|entry| entry.path.clone()).collect();
    let mut folder_paths = HashSet::new();
    for entry in &entries {
        let mut parent = entry.path.rsplit_once('/').map(|(parent, _)| parent);
        while let Some(path) = parent {
            if !path.is_empty() {
                folder_paths.insert(path.to_owned());
            }
            parent = path.rsplit_once('/').map(|(parent, _)| parent);
        }
    }
    for folder in folder_paths {
        if !entries.iter().any(|entry| entry.path == folder) {
            entries.push(ArchiveEntry {
                path: folder.clone(),
                name: folder.rsplit('/').next().unwrap_or(&folder).to_owned(),
                kind: "folder".into(),
                size: 0,
                offset: 0,
                encoding: Some("rpf9-folder".into()),
                stored_size: None,
                entry_type: None,
                resource_system_flags: None,
                resource_graphics_flags: None,
            });
        }
    }
    let session = Arc::new(Rpf9Session {
        executable,
        archive: game_archive,
        entry_paths,
        rename_allowed,
    });
    rpf9_archives()
        .lock()
        .map_err(|_| "RPF9 archive cache is unavailable".to_owned())?
        .insert(path.clone(), session);
    let key_source = executable_path
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "selected executable".into());
    let nested_browsing_copy = Path::new(&path).file_name().is_some_and(|name| {
        name.to_string_lossy()
            .starts_with(&format!("rpf9-studio-nested-{}-", std::process::id()))
    });
    Ok(ArchiveInfo {
        path,
        version: "RPF9".into(),
        detected_magic,
        raw_container: false,
        read_only: nested_browsing_copy,
        entry_count,
        toc_size,
        toc_status: "OPEN".into(),
        entropy: 0.0,
        file_size,
        entries,
        signatures: Vec::new(),
        format_note: format!("RPF9 TOC decrypted with keys derived locally from {key_source}. {} Rebuilt RPF9 archives cannot retain Rockstar's valid signature and generally require a compatible signature-check bypass/mod loader. Some uncommon TOC layouts and resource forms remain unsupported; failures leave the source unchanged. {named_count} entries resolved from the active names database; {unresolved} remain hash/index labels. Entry payload decoding depends on its codec; unsupported codecs remain unavailable.", if nested_browsing_copy { "This is a temporary browsing copy of a nested archive and is read-only; edits to it cannot be reinserted into its parent." } else { "Edits are rebuilt to a separate file; the source archive is never overwritten." }),
    })
}

pub fn open_disk_folder(path: String) -> Result<ArchiveInfo, String> {
    let selected = Path::new(&path);
    let selected_metadata = fs::symlink_metadata(selected)
        .map_err(|e| format!("Could not inspect folder {path}: {e}"))?;
    if selected_metadata.file_type().is_symlink() || !selected_metadata.is_dir() {
        return Err("Select a regular folder (not a symbolic link).".into());
    }
    let root = selected
        .canonicalize()
        .map_err(|e| format!("Could not open folder {path}: {e}"))?;
    let files = collect_folder_files(&root)?;
    let mut total_size = 0u64;
    let entries = files
        .into_iter()
        .map(|(relative, _file_path, size)| {
            total_size = total_size.saturating_add(size);
            ArchiveEntry {
                name: relative.rsplit('/').next().unwrap_or(&relative).to_owned(),
                path: relative,
                kind: "file".into(),
                size,
                offset: 0,
                encoding: None,
                stored_size: None,
                entry_type: None,
                resource_system_flags: None,
                resource_graphics_flags: None,
            }
        })
        .collect::<Vec<_>>();
    if entries.len() > 2_000_000 {
        return Err("Folder contains more than the supported 2,000,000 files.".into());
    }
    Ok(ArchiveInfo {
        path: root.to_string_lossy().into_owned(),
        version: "Folder".into(),
        detected_magic: "LOCAL DIRECTORY".into(),
        raw_container: false,
        read_only: true,
        entry_count: entries.len() as u32,
        toc_size: 0,
        toc_status: "OPEN".into(),
        entropy: 0.0,
        file_size: total_size,
        entries,
        signatures: Vec::new(),
        format_note: "Local folder view. Read-only; no files are copied or modified. Symbolic links and special filesystem objects are not followed.".into(),
    })
}

pub fn read_folder_file(
    root_path: String,
    relative_path: String,
    offset: u64,
    length: usize,
) -> Result<Vec<u8>, String> {
    if length > MAX_SLICE_BYTES {
        return Err(format!("Folder file read is limited to {} MiB per request.", MAX_SLICE_BYTES / (1024 * 1024)));
    }
    let relative = normalize_archive_path(&relative_path)?;
    let root = Path::new(&root_path)
        .canonicalize()
        .map_err(|e| format!("Could not open folder {root_path}: {e}"))?;
    let path = root.join(relative.replace('/', std::path::MAIN_SEPARATOR_STR));
    let mut current = root.clone();
    let components: Vec<_> = relative.split('/').collect();
    for (index, component) in components.iter().enumerate() {
        current.push(component);
        let metadata = fs::symlink_metadata(&current).map_err(|e| format!("Could not inspect folder file: {e}"))?;
        let kind = metadata.file_type();
        if kind.is_symlink() || (index + 1 == components.len() && !kind.is_file()) || (index + 1 < components.len() && !kind.is_dir()) {
            return Err("Folder file path traverses a symbolic link or is not a regular file.".into());
        }
    }
    let canonical = path
        .canonicalize()
        .map_err(|e| format!("Could not resolve folder file: {e}"))?;
    if !canonical.starts_with(&root) {
        return Err("Folder file path is outside the selected folder.".into());
    }
    let mut file = File::open(&canonical).map_err(|e| format!("Could not open folder file: {e}"))?;
    let size = file.metadata().map_err(|e| e.to_string())?.len();
    let end = offset.checked_add(length as u64).ok_or("Folder file read range overflow")?;
    if end > size {
        return Err("Folder file read is past the end of the file.".into());
    }
    file.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
    let mut bytes = vec![0u8; length];
    file.read_exact(&mut bytes).map_err(|e| format!("Could not read folder file: {e}"))?;
    Ok(bytes)
}

pub fn open_rpf(path: String) -> Result<ArchiveInfo, String> {
    let mut file = File::open(&path).map_err(|e| format!("Could not open {path}: {e}"))?;
    let file_size = file.metadata().map_err(|e| e.to_string())?.len();
    if file_size == 0 {
        return Err("The selected file is empty and cannot contain an RPF header.".into());
    }
    let mut prefix = vec![0u8; file_size.min(4096) as usize];
    file.read_exact(&mut prefix)
        .map_err(|e| format!("Could not read archive header: {e}"))?;
    let detected_magic = format_magic(&prefix);
    let direct_version = magic_version(&prefix);
    let scanned_header = scan_header_signature(&prefix);
    let prefixed_header = scanned_header.as_ref().filter(|(offset, _)| *offset > 0);
    if has_reversed_console_magic(&prefix) {
        if prefix.len() >= 0x40 {
            // A missing or mismatched local executable should not prevent raw inspection.
            let _ = auto_load_project_executable();
        }
        return open_rpf9_archive(&mut file, path, file_size, detected_magic, &prefix);
    }
    let raw_mode = direct_version.is_none() || prefix.len() < HEADER_LEN;

    if raw_mode {
        let inferred_version = scanned_header
            .as_ref()
            .map(|(_, version)| version.clone())
            .unwrap_or_else(|| "RPF9".to_owned());
        let signatures = find_signatures_in_file(&mut file, file_size)?;
        let entries = raw_container_entries(file_size, signatures.clone());
        let toc_entropy = entropy(&prefix);
        let prefix_note = prefixed_header
            .map(|(offset, _)| format!(" RPF header signature found at file offset 0x{offset:X}."))
            .unwrap_or_default();
        let format_note = format!(
            "Raw / Encrypted RPF9 Container mode. Initial bytes: {detected_magic}.{prefix_note} Scanned at most {} MB for common asset signatures; use the full-file payload entry to inspect later regions. Proprietary model/resource tables are not decoded.",
            CARVE_SCAN_LIMIT / (1024 * 1024)
        );
        return Ok(ArchiveInfo {
            path,
            version: inferred_version,
            detected_magic,
            raw_container: true,
            read_only: true,
            entry_count: entries.len() as u32,
            toc_size: 0,
            toc_status: "RAW / ENCRYPTED".into(),
            entropy: toc_entropy,
            file_size,
            entries,
            signatures,
            format_note,
        });
    }

    let version = direct_version.expect("checked above");
    let entry_count = LittleEndian::read_u32(&prefix[4..8]);
    let toc_size = LittleEndian::read_u32(&prefix[8..12]);
    if version == "RPF7" && prefix[12..16] != *CUSTOM_MARKER {
        let names_length = (toc_size & 0x0FFF_FFFF) as usize;
        let table_size = (entry_count as usize)
            .checked_mul(16)
            .ok_or("RPF7 table size overflow")?;
        let total = HEADER_LEN
            .checked_add(table_size)
            .and_then(|n| n.checked_add(names_length))
            .ok_or("RPF7 TOC size overflow")?;
        if entry_count == 0
            || entry_count > 2_000_000
            || total > MAX_TOC_BYTES
            || total as u64 > file_size
        {
            return Err(
                "RPF7 table dimensions are invalid or exceed the 64 MB safety limit.".into(),
            );
        }
        let mut toc = vec![0u8; total];
        file.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        file.read_exact(&mut toc)
            .map_err(|e| format!("Could not read RPF7 table: {e}"))?;
        match parse_rpf7_toc(&toc, entry_count, names_length, file_size) {
            Ok((mut entries, toc_status)) => {
                for entry in &mut entries {
                    if entry.kind == "resource" && entry.stored_size == Some(0xFF_FFFF) {
                        file.seek(SeekFrom::Start(entry.offset))
                            .map_err(|e| e.to_string())?;
                        let mut resource_header = [0u8; 16];
                        file.read_exact(&mut resource_header).map_err(|e| {
                            format!("Could not read RPF7 resource size header: {e}")
                        })?;
                        let size = resource_header[7] as u64
                            | (resource_header[14] as u64) << 8
                            | (resource_header[5] as u64) << 16
                            | (resource_header[2] as u64) << 24;
                        entry.size = size;
                        entry.stored_size = Some(size);
                    }
                }
                return Ok(ArchiveInfo {
                    path, version, detected_magic, raw_container: false, read_only: false,
                    entry_count: entries.len() as u32, toc_size, toc_status,
                    entropy: entropy(&toc[HEADER_LEN..]), file_size, entries,
                    signatures: Vec::new(),
                    format_note: "RPF7 directory/file table decoded. Folder navigation, extraction, and preview are enabled.".into(),
                });
            }
            Err(reason) => {
                let signatures = find_signatures_in_file(&mut file, file_size)?;
                let entries = raw_container_entries(file_size, signatures.clone());
                return Ok(ArchiveInfo {
                    path, version, detected_magic, raw_container: true, read_only: true,
                    entry_count: entries.len() as u32, toc_size,
                    toc_status: if reason.contains("unsupported encryption") { "ENCRYPTED".into() } else { "UNKNOWN".into() },
                    entropy: entropy(&toc[HEADER_LEN..]), file_size, entries, signatures,
                    format_note: format!("Could not decode this RPF7 directory table: {reason} The archive remains available as a raw payload."),
                });
            }
        }
    }
    let valid_toc_range = (toc_size as u64) <= file_size.saturating_sub(HEADER_LEN as u64);
    let toc_available = valid_toc_range && (toc_size as usize) <= MAX_TOC_BYTES;
    let mut toc = Vec::new();
    if toc_available {
        toc.resize(toc_size as usize, 0);
        file.seek(SeekFrom::Start(HEADER_LEN as u64))
            .map_err(|e| e.to_string())?;
        file.read_exact(&mut toc).map_err(|e| e.to_string())?;
    }
    let toc_entropy = if toc_available { entropy(&toc) } else { 8.0 };
    let studio_toc = prefix.get(12..16) == Some(CUSTOM_MARKER.as_slice());
    let mut signatures = Vec::new();
    let decoded_studio_toc = studio_toc && toc_available;
    let (entries, toc_status, format_note) = if decoded_studio_toc {
        let mut custom_bytes = prefix[..HEADER_LEN].to_vec();
        custom_bytes.extend_from_slice(&toc);
        let entries = parse_custom_toc(&custom_bytes, entry_count, toc_size, file_size)?;
        (
            entries,
            "OPEN".to_owned(),
            "RPF9 Studio sector-aligned TOC decoded.".to_owned(),
        )
    } else {
        signatures = find_signatures_in_file(&mut file, file_size)?;
        let entries = raw_container_entries(file_size, signatures.clone());
        let note = format!("{} table layout. Raw payload and {} carved signatures are available (scan capped at {} MB). Proprietary model/resource tables are not decoded.", if toc_entropy > 7.5 { "High-entropy/encrypted" } else { "Unsupported" }, signatures.len(), CARVE_SCAN_LIMIT / (1024 * 1024));
        (
            entries,
            if toc_entropy > 7.5 {
                "ENCRYPTED".to_owned()
            } else {
                "UNKNOWN".to_owned()
            },
            note,
        )
    };
    let visible_count = if entries.is_empty() {
        entry_count
    } else {
        entries.len() as u32
    };
    Ok(ArchiveInfo {
        path,
        version,
        detected_magic,
        raw_container: !decoded_studio_toc,
        read_only: !decoded_studio_toc,
        entry_count: visible_count,
        toc_size,
        toc_status,
        entropy: toc_entropy,
        file_size,
        entries,
        signatures,
        format_note,
    })
}

pub fn read_slice(path: String, offset: u64, length: usize) -> Result<Vec<u8>, String> {
    if length > MAX_SLICE_BYTES {
        return Err(format!(
            "Requested slice is {length} bytes; maximum is {MAX_SLICE_BYTES} bytes."
        ));
    }
    let mut file = File::open(&path).map_err(|e| format!("Could not open {path}: {e}"))?;
    let file_size = file.metadata().map_err(|e| e.to_string())?.len();
    let end = offset
        .checked_add(length as u64)
        .ok_or("Requested range overflow")?;
    if end > file_size {
        return Err(format!(
            "Requested bytes [{offset}, {end}) exceed file size {file_size}"
        ));
    }
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| e.to_string())?;
    let mut data = vec![0u8; length];
    file.read_exact(&mut data)
        .map_err(|e| format!("Could not read requested bytes: {e}"))?;
    Ok(data)
}

fn read_rpf9_entry(
    path: &str,
    offset: u64,
    size: u64,
    stored_size: Option<u64>,
    max_decoded_size: u64,
) -> Result<Vec<u8>, String> {
    if size > max_decoded_size {
        return Err(format!(
            "RPF9 decoded entry is {} MiB; this operation is limited to {} MiB.",
            size / (1024 * 1024),
            max_decoded_size / (1024 * 1024)
        ));
    }
    let session = rpf9_archives()
        .lock()
        .map_err(|_| "RPF9 archive cache is unavailable".to_owned())?
        .get(path)
        .cloned()
        .ok_or_else(|| {
            "RPF9 session is unavailable; reopen the archive after selecting its game executable."
                .to_owned()
        })?;
    let entry = session
        .archive
        .entries
        .iter()
        .find(|entry| {
            entry.offset == offset
                && entry.size == size
                && stored_size.is_none_or(|stored| entry.stored == stored)
        })
        .ok_or_else(|| "RPF9 entry does not match the opened table of contents.".to_owned())?;
    let max_stored_size = max_decoded_size.saturating_add(16 * 1024 * 1024);
    if entry.stored > max_stored_size {
        return Err(format!(
            "RPF9 stored entry is {} MiB; this operation is limited to {} MiB of stored data.",
            entry.stored / (1024 * 1024),
            max_stored_size / (1024 * 1024)
        ));
    }
    let bytes = session
        .archive
        .read(&session.executable, entry)
        .map_err(|e| format!("Could not decode RPF9 entry: {e:#}"))?;
    if bytes.len() as u64 != size {
        return Err(format!(
            "RPF9 decoder returned {} bytes; expected {size}.",
            bytes.len()
        ));
    }
    Ok(bytes)
}

pub fn read_entry(
    path: String,
    offset: u64,
    size: u64,
    stored_size: Option<u64>,
    encoding: Option<String>,
) -> Result<Vec<u8>, String> {
    if encoding.as_deref() == Some("rpf9") {
        return read_rpf9_entry(&path, offset, size, stored_size, MAX_RPF9_PREVIEW_BYTES);
    }
    if size > MAX_SLICE_BYTES as u64 {
        return Err(format!(
            "Entry preview is {} MB; preview is limited to {} MB. Extract it instead.",
            size / (1024 * 1024),
            MAX_SLICE_BYTES / (1024 * 1024)
        ));
    }
    let stored = stored_size.unwrap_or(size);
    let stored = usize::try_from(stored).map_err(|_| "Stored entry is too large to preview")?;
    if encoding.as_deref() == Some("encrypted") {
        return Err(
            "This RPF7 entry is encrypted and requires the matching game key to preview.".into(),
        );
    }
    let bytes = read_slice(path, offset, stored)?;
    if encoding.as_deref() == Some("deflate") {
        let decoder = DeflateDecoder::new(bytes.as_slice());
        let mut output = Vec::with_capacity(size as usize);
        decoder
            .take(size.saturating_add(1))
            .read_to_end(&mut output)
            .map_err(|e| format!("Could not decompress entry: {e}"))?;
        if output.len() as u64 != size {
            return Err(format!(
                "Decompressed entry size mismatch: expected {size}, got {}.",
                output.len()
            ));
        }
        Ok(output)
    } else {
        Ok(bytes)
    }
}

pub fn extract_entry_file(
    source_path: String,
    offset: u64,
    size: u64,
    stored_size: Option<u64>,
    encoding: Option<String>,
    output_path: String,
) -> Result<String, String> {
    if encoding.as_deref() == Some("rpf9") {
        let bytes = read_rpf9_entry(
            &source_path,
            offset,
            size,
            stored_size,
            MAX_RPF9_EXTRACT_BYTES,
        )?;
        if let Some(parent) = Path::new(&output_path).parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }
        fs::write(&output_path, bytes)
            .map_err(|e| format!("Could not write decoded RPF9 entry {output_path}: {e}"))?;
        return Ok(output_path);
    }
    if encoding.as_deref() == Some("encrypted") {
        return Err(
            "This RPF7 entry is encrypted and requires the matching game key to extract.".into(),
        );
    }
    if encoding.as_deref() != Some("deflate") {
        return extract_slice(
            source_path,
            offset,
            stored_size.unwrap_or(size),
            output_path,
        );
    }
    let mut source =
        File::open(&source_path).map_err(|e| format!("Could not open {source_path}: {e}"))?;
    source
        .seek(SeekFrom::Start(offset))
        .map_err(|e| e.to_string())?;
    let limited = source.take(stored_size.unwrap_or(size));
    let decoder = DeflateDecoder::new(limited);
    if let Some(parent) = Path::new(&output_path).parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let mut output =
        File::create(&output_path).map_err(|e| format!("Could not create {output_path}: {e}"))?;
    let copied = std::io::copy(&mut decoder.take(size.saturating_add(1)), &mut output)
        .map_err(|e| format!("Could not decompress entry: {e}"))?;
    if copied != size {
        return Err(format!(
            "Decompressed entry size mismatch: expected {size}, got {copied}."
        ));
    }
    output.flush().map_err(|e| e.to_string())?;
    Ok(output_path)
}

pub fn open_nested_archive(
    source_path: String,
    offset: u64,
    size: u64,
    stored_size: Option<u64>,
    encoding: Option<String>,
) -> Result<ArchiveInfo, String> {
    if size > MAX_NESTED_ARCHIVE_BYTES {
        return Err(format!(
            "Nested archive is larger than the 2 GB open limit. Extract it to disk and open it separately."
        ));
    }
    let id = NESTED_TEMP_ID.fetch_add(1, Ordering::Relaxed);
    let temp_path = std::env::temp_dir().join(format!(
        "rpf9-studio-nested-{}-{id}.rpf",
        std::process::id()
    ));
    let temp_path = temp_path.to_string_lossy().into_owned();
    if let Err(error) = extract_entry_file(
        source_path,
        offset,
        size,
        stored_size,
        encoding,
        temp_path.clone(),
    ) {
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }
    match open_rpf(temp_path.clone()) {
        Ok(info) => {
            let recognized_magic = info.detected_magic.starts_with("52 50 46 ")
                || (info.detected_magic.len() == 11 && info.detected_magic.ends_with("46 50 52"));
            if !recognized_magic {
                let _ = fs::remove_file(&temp_path);
                return Err(
                    "The selected entry does not contain a recognized RPF archive header.".into(),
                );
            }
            Ok(info)
        }
        Err(error) => {
            let _ = fs::remove_file(&temp_path);
            Err(error)
        }
    }
}

pub fn close_nested_archive(path: String) -> Result<(), String> {
    let candidate = Path::new(&path);
    let temp_dir = std::env::temp_dir();
    let expected_prefix = format!("rpf9-studio-nested-{}-", std::process::id());
    if candidate.parent() != Some(temp_dir.as_path())
        || !candidate
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with(&expected_prefix))
    {
        return Err("Refusing to remove a file that is not a temporary nested archive.".into());
    }
    if let Some(cache) = RPF9_ARCHIVES.get() {
        cache
            .lock()
            .map_err(|_| "RPF9 archive cache is unavailable".to_owned())?
            .remove(&path);
    }
    fs::remove_file(candidate).map_err(|e| format!("Could not remove temporary archive: {e}"))
}

pub fn extract_slice(
    source_path: String,
    offset: u64,
    length: u64,
    output_path: String,
) -> Result<String, String> {
    let mut source =
        File::open(&source_path).map_err(|e| format!("Could not open {source_path}: {e}"))?;
    let file_size = source.metadata().map_err(|e| e.to_string())?.len();
    let end = offset
        .checked_add(length)
        .ok_or("Requested range overflow")?;
    if end > file_size {
        return Err(format!(
            "Requested bytes [{offset}, {end}) exceed file size {file_size}"
        ));
    }
    if let Some(parent) = Path::new(&output_path).parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let mut output =
        File::create(&output_path).map_err(|e| format!("Could not create {output_path}: {e}"))?;
    source
        .seek(SeekFrom::Start(offset))
        .map_err(|e| e.to_string())?;
    let mut remaining = length;
    let mut buffer = [0u8; 1024 * 1024];
    while remaining > 0 {
        let wanted = remaining.min(buffer.len() as u64) as usize;
        let read = source
            .read(&mut buffer[..wanted])
            .map_err(|e| e.to_string())?;
        if read == 0 {
            return Err("Unexpected end of source while extracting range.".into());
        }
        output
            .write_all(&buffer[..read])
            .map_err(|e| e.to_string())?;
        remaining -= read as u64;
    }
    output.flush().map_err(|e| e.to_string())?;
    Ok(output_path)
}

fn align_sector(value: u64) -> u64 {
    value.div_ceil(SECTOR_SIZE) * SECTOR_SIZE
}

enum StudioWriteData {
    Bytes(Vec<u8>),
    Disk {
        path: String,
        size: u64,
    },
    Archive {
        path: String,
        offset: u64,
        size: u64,
    },
}

impl StudioWriteData {
    fn size(&self) -> u64 {
        match self {
            Self::Bytes(data) => data.len() as u64,
            Self::Disk { size, .. } | Self::Archive { size, .. } => *size,
        }
    }

    fn read_for_edit(&self) -> Result<Vec<u8>, String> {
        let size = self.size();
        if size > MAX_IN_MEMORY_EDIT_BYTES {
            return Err(format!(
                "Byte-level edits are limited to {} MiB per entry; replace the whole file instead.",
                MAX_IN_MEMORY_EDIT_BYTES / (1024 * 1024)
            ));
        }
        match self {
            Self::Bytes(data) => Ok(data.clone()),
            Self::Disk { path, size } => read_file_range(path, 0, *size),
            Self::Archive { path, offset, size } => read_file_range(path, *offset, *size),
        }
    }
}

fn read_file_range(path: &str, offset: u64, size: u64) -> Result<Vec<u8>, String> {
    let capacity = usize::try_from(size).map_err(|_| "Entry is too large to edit in memory")?;
    let mut file = File::open(path).map_err(|e| e.to_string())?;
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| e.to_string())?;
    let mut data = vec![0u8; capacity];
    file.read_exact(&mut data).map_err(|e| e.to_string())?;
    Ok(data)
}

fn write_archive(output_path: &str, items: Vec<(ArchiveEntry, Vec<u8>)>) -> Result<(), String> {
    write_archive_sources(
        output_path,
        items
            .into_iter()
            .map(|(entry, data)| (entry, StudioWriteData::Bytes(data)))
            .collect(),
    )
}

fn write_archive_sources(
    output_path: &str,
    items: Vec<(ArchiveEntry, StudioWriteData)>,
) -> Result<(), String> {
    let mut entries: Vec<ArchiveEntry> = items.iter().map(|(entry, _)| entry.clone()).collect();
    let mut toc_bytes = Vec::new();
    let mut stable = false;
    for _ in 0..64 {
        let mut cursor = align_sector(HEADER_LEN as u64 + toc_bytes.len() as u64);
        for (entry, (_, data)) in entries.iter_mut().zip(items.iter()) {
            entry.offset = cursor;
            entry.size = data.size();
            cursor = align_sector(
                cursor
                    .checked_add(data.size())
                    .ok_or("Archive size overflow")?,
            );
        }
        let next = serde_json::to_vec(&TocDocument {
            format: "rpf9-studio/1".into(),
            entries: entries.clone(),
        })
        .map_err(|e| e.to_string())?;
        if next.len() == toc_bytes.len() {
            toc_bytes = next;
            stable = true;
            break;
        }
        toc_bytes = next;
    }
    if !stable {
        return Err("Could not stabilize archive table offsets.".into());
    }
    let data_start = align_sector(HEADER_LEN as u64 + toc_bytes.len() as u64);
    if entries.len() > u32::MAX as usize || toc_bytes.len() > u32::MAX as usize {
        return Err("Archive exceeds supported table limits.".into());
    }
    let final_data_start = align_sector(HEADER_LEN as u64 + toc_bytes.len() as u64);
    if entries.first().is_some_and(|e| e.offset < final_data_start) {
        return Err(
            "Archive table grew beyond its reserved data region; try fewer or shorter paths."
                .into(),
        );
    }

    let mut output =
        File::create(output_path).map_err(|e| format!("Could not create output file: {e}"))?;
    let mut header = [0u8; HEADER_LEN];
    header[..4].copy_from_slice(b"RPF9");
    LittleEndian::write_u32(&mut header[4..8], entries.len() as u32);
    LittleEndian::write_u32(&mut header[8..12], toc_bytes.len() as u32);
    header[12..16].copy_from_slice(CUSTOM_MARKER);
    output
        .write_all(&header)
        .and_then(|_| output.write_all(&toc_bytes))
        .map_err(|e| e.to_string())?;
    let mut position = (HEADER_LEN + toc_bytes.len()) as u64;
    if position < data_start {
        write_zeros(&mut output, data_start - position)?;
        position = data_start;
    }
    for ((_, data), entry) in items.iter().zip(entries.iter()) {
        if position < entry.offset {
            write_zeros(&mut output, entry.offset - position)?;
        }
        let copied = match data {
            StudioWriteData::Bytes(bytes) => {
                output.write_all(bytes).map_err(|e| e.to_string())?;
                bytes.len() as u64
            }
            StudioWriteData::Disk { path, size } => {
                let source = File::open(path).map_err(|e| e.to_string())?;
                std::io::copy(&mut source.take(*size), &mut output).map_err(|e| e.to_string())?
            }
            StudioWriteData::Archive { path, offset, size } => {
                let mut source = File::open(path).map_err(|e| e.to_string())?;
                source
                    .seek(SeekFrom::Start(*offset))
                    .map_err(|e| e.to_string())?;
                std::io::copy(&mut source.take(*size), &mut output).map_err(|e| e.to_string())?
            }
        };
        if copied != data.size() {
            return Err(format!(
                "Payload changed while rebuilding: expected {} bytes, copied {copied}.",
                data.size()
            ));
        }
        position = entry.offset + copied;
    }
    output.flush().map_err(|e| e.to_string())?;
    Ok(())
}

fn write_zeros(writer: &mut impl Write, count: u64) -> Result<(), String> {
    let zeros = [0u8; 8192];
    let mut remaining = count;
    while remaining > 0 {
        let n = remaining.min(zeros.len() as u64) as usize;
        writer.write_all(&zeros[..n]).map_err(|e| e.to_string())?;
        remaining -= n as u64;
    }
    Ok(())
}

enum Rpf7DataSource {
    Archive { offset: u64 },
    Disk(String),
    Bytes(Vec<u8>),
}

struct Rpf7FileRecord {
    entry: ArchiveEntry,
    original_path: String,
    source: Rpf7DataSource,
}

fn repack_rpf7(
    source_path: &str,
    output_path: &str,
    archive: &ArchiveInfo,
    operations: &[PatchOp],
) -> Result<String, String> {
    if archive.toc_status != "OPEN" {
        return Err("Only unencrypted/Open RPF7 archives can be rebuilt without game keys.".into());
    }
    let mut files = Vec::new();
    let mut folders = HashSet::new();
    for entry in &archive.entries {
        if entry.kind == "folder" {
            folders.insert(entry.path.clone());
            continue;
        }
        files.push(Rpf7FileRecord {
            entry: entry.clone(),
            original_path: entry.path.clone(),
            source: Rpf7DataSource::Archive {
                offset: entry.offset,
            },
        });
    }
    let mut folder_aliases: HashMap<String, String> = folders
        .iter()
        .map(|path| (path.clone(), path.clone()))
        .collect();
    for operation in operations.iter().filter(|op| op.op == "rename") {
        let next = normalize_archive_path(
            operation
                .new_path
                .as_deref()
                .ok_or("Rename operation is missing newPath")?,
        )?;
        let current_folder = folder_aliases
            .get(&operation.path)
            .cloned()
            .unwrap_or_else(|| operation.path.clone());
        if folders.contains(&current_folder) {
            let prefix = format!("{current_folder}/");
            if next.starts_with(&prefix) {
                return Err("A folder cannot be moved inside itself.".into());
            }
            let descendants: Vec<_> = folders
                .iter()
                .filter(|path| path.starts_with(&prefix))
                .cloned()
                .collect();
            folders.remove(&current_folder);
            folders.insert(next.clone());
            for path in descendants {
                folders.remove(&path);
                folders.insert(format!("{}{}", next, &path[current_folder.len()..]));
            }
            for file in &mut files {
                if file.entry.path.starts_with(&prefix) {
                    file.entry.path =
                        format!("{}{}", next, &file.entry.path[current_folder.len()..]);
                    file.entry.name = file
                        .entry
                        .path
                        .rsplit('/')
                        .next()
                        .unwrap_or(&file.entry.path)
                        .to_owned();
                }
            }
            for current in folder_aliases.values_mut() {
                if *current == current_folder || current.starts_with(&prefix) {
                    *current = format!("{}{}", next, &current[current_folder.len()..]);
                }
            }
        } else if let Some(file) = files
            .iter_mut()
            .find(|file| file.entry.path == operation.path || file.original_path == operation.path)
        {
            file.entry.path = next.clone();
            file.entry.name = next.rsplit('/').next().unwrap_or(&next).to_owned();
        }
    }
    for operation in operations
        .iter()
        .filter(|op| op.op == "replaceFile" || op.op == "replaceText" || op.op == "replaceBytes")
    {
        let file = files
            .iter_mut()
            .find(|file| file.entry.path == operation.path || file.original_path == operation.path)
            .ok_or_else(|| {
                format!(
                    "Could not find archive entry '{}' to replace",
                    operation.path
                )
            })?;
        if operation.op == "replaceFile" {
            let disk = operation
                .disk_path
                .as_ref()
                .ok_or("Replace operation is missing diskPath")?;
            file.entry.size = fs::metadata(disk).map_err(|e| e.to_string())?.len();
            file.entry.kind = "file".into();
            file.entry.stored_size = None;
            file.entry.encoding = None;
            file.entry.entry_type = Some("file".into());
            file.entry.resource_system_flags = None;
            file.entry.resource_graphics_flags = None;
            file.source = Rpf7DataSource::Disk(disk.clone());
        } else {
            let mut data = match &file.source {
                Rpf7DataSource::Archive { .. } => read_entry(
                    source_path.to_owned(),
                    file.entry.offset,
                    file.entry.size,
                    file.entry.stored_size,
                    file.entry.encoding.clone(),
                )?,
                Rpf7DataSource::Disk(path) => fs::read(path).map_err(|e| e.to_string())?,
                Rpf7DataSource::Bytes(bytes) => bytes.clone(),
            };
            if operation.op == "replaceText" {
                data = operation
                    .text
                    .as_ref()
                    .ok_or("Text edit is missing text")?
                    .as_bytes()
                    .to_vec();
            } else {
                let at = usize::try_from(operation.offset.unwrap_or(0))
                    .map_err(|_| "Byte edit offset is too large")?;
                let replacement = operation
                    .bytes
                    .as_deref()
                    .ok_or("Byte edit is missing bytes")?;
                let end = at
                    .checked_add(replacement.len())
                    .ok_or("Byte edit range overflow")?;
                if end > data.len() {
                    return Err("Byte edit exceeds the entry size".into());
                }
                data[at..end].copy_from_slice(replacement);
            }
            file.entry.size = data.len() as u64;
            file.entry.kind = "file".into();
            file.entry.stored_size = None;
            file.entry.encoding = None;
            file.entry.entry_type = Some("file".into());
            file.entry.resource_system_flags = None;
            file.entry.resource_graphics_flags = None;
            file.source = Rpf7DataSource::Bytes(data);
        }
    }
    for operation in operations.iter().filter(|op| op.op == "delete") {
        let current_path = folder_aliases
            .get(&operation.path)
            .cloned()
            .unwrap_or_else(|| operation.path.clone());
        if folders.contains(&current_path) {
            let prefix = format!("{current_path}/");
            files.retain(|file| {
                file.entry.path != current_path && !file.entry.path.starts_with(&prefix)
            });
            folders.retain(|path| path != &current_path && !path.starts_with(&prefix));
            folder_aliases.retain(|_, path| path != &current_path && !path.starts_with(&prefix));
        } else {
            files.retain(|file| {
                file.entry.path != current_path && file.original_path != operation.path
            });
        }
    }
    for operation in operations.iter().filter(|op| op.op == "inject") {
        let disk = operation
            .disk_path
            .as_ref()
            .ok_or("Inject operation is missing diskPath")?;
        let path = normalize_archive_path(&operation.path)?;
        if files.iter().any(|file| file.entry.path == path) {
            return Err(format!("An entry named '{path}' already exists."));
        }
        let size = fs::metadata(disk).map_err(|e| e.to_string())?.len();
        files.push(Rpf7FileRecord {
            original_path: path.clone(),
            entry: ArchiveEntry {
                name: path.rsplit('/').next().unwrap_or(&path).to_owned(),
                path: path.clone(),
                kind: "file".into(),
                size,
                offset: 0,
                encoding: None,
                stored_size: None,
                entry_type: Some("file".into()),
                resource_system_flags: None,
                resource_graphics_flags: None,
            },
            source: Rpf7DataSource::Disk(disk.clone()),
        });
    }
    for file in &files {
        let mut parent = Path::new(&file.entry.path).parent();
        while let Some(path) = parent {
            let text = path.to_string_lossy().replace('\\', "/");
            if !text.is_empty() {
                folders.insert(text);
            }
            parent = path.parent();
        }
    }
    let file_paths: Vec<String> = files.iter().map(|file| file.entry.path.clone()).collect();
    let folder_paths: Vec<String> = folders.iter().cloned().collect();
    validate_archive_paths(&file_paths, &folder_paths)?;
    let mut children: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for folder in &folders {
        let parent = Path::new(folder)
            .parent()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        children.entry(parent).or_default().push(folder.clone());
    }
    for file in &files {
        let parent = Path::new(&file.entry.path)
            .parent()
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_default();
        children
            .entry(parent)
            .or_default()
            .push(file.entry.path.clone());
    }
    for values in children.values_mut() {
        values.sort();
    }
    #[derive(Clone)]
    struct Row {
        path: String,
        folder: bool,
        first: u32,
        count: u32,
        name: u16,
    }
    let mut rows = vec![Row {
        path: String::new(),
        folder: true,
        first: 0,
        count: 0,
        name: 0,
    }];
    let mut directory_rows = HashMap::from([(String::new(), 0usize)]);
    let mut directory_queue = vec![String::new()];
    let mut queue_index = 0;
    while queue_index < directory_queue.len() {
        let parent = directory_queue[queue_index].clone();
        queue_index += 1;
        let items = children.get(&parent).cloned().unwrap_or_default();
        if items.len() > u32::MAX as usize || rows.len().saturating_add(items.len()) > 2_000_000 {
            return Err("RPF7 archive exceeds the entry safety limit".into());
        }
        let first = rows.len() as u32;
        let dir_index = *directory_rows
            .get(&parent)
            .ok_or("RPF7 directory row is missing")?;
        rows[dir_index].first = first;
        rows[dir_index].count = items.len() as u32;
        for path in items {
            let folder = folders.contains(&path);
            let row_index = rows.len();
            rows.push(Row {
                path: path.clone(),
                folder,
                first: 0,
                count: 0,
                name: 0,
            });
            if folder {
                if directory_rows.insert(path.clone(), row_index).is_some() {
                    return Err(format!("Duplicate RPF7 folder path '{path}'"));
                }
                directory_queue.push(path);
            }
        }
    }
    if rows.len() > 2_000_000 || files.len() > u32::MAX as usize {
        return Err("RPF7 archive exceeds the entry safety limit".into());
    }
    let file_by_path: HashMap<String, usize> = files
        .iter()
        .enumerate()
        .map(|(i, f)| (f.entry.path.clone(), i))
        .collect();
    let mut names = Vec::new();
    for row in &mut rows {
        row.name =
            u16::try_from(names.len()).map_err(|_| "RPF7 names table exceeds 65535 bytes")?;
        if !row.path.is_empty() {
            names.extend_from_slice(row.path.rsplit('/').next().unwrap_or(&row.path).as_bytes());
        }
        names.push(0);
    }
    let toc_bytes = rows
        .len()
        .checked_mul(16)
        .and_then(|n| n.checked_add(names.len()))
        .ok_or("RPF7 table size overflow")?;
    if names.len() > 0x0FFF_FFFF {
        return Err("RPF7 names table is too large".into());
    }
    let data_start = align_sector((HEADER_LEN + toc_bytes) as u64);
    let mut output_file =
        File::create(output_path).map_err(|e| format!("Could not create output file: {e}"))?;
    let mut offsets = HashMap::new();
    let payload_length = |file: &Rpf7FileRecord| match &file.source {
        Rpf7DataSource::Archive { .. } => file.entry.stored_size.unwrap_or(file.entry.size),
        Rpf7DataSource::Disk(_) => file.entry.size,
        Rpf7DataSource::Bytes(data) => data.len() as u64,
    };
    let mut cursor = data_start;
    for file in &files {
        cursor = align_sector(cursor);
        let stored = payload_length(file);
        offsets.insert(file.entry.path.clone(), cursor);
        cursor = cursor
            .checked_add(stored)
            .ok_or("RPF7 archive size overflow")?;
    }
    let mut table = vec![0u8; rows.len() * 16];
    let source_file = File::open(source_path).map_err(|e| e.to_string())?;
    for (i, row) in rows.iter().enumerate() {
        let at = i * 16;
        let name = row.name as u32;
        if row.folder {
            LittleEndian::write_u32(&mut table[at..at + 4], name);
            LittleEndian::write_u32(&mut table[at + 4..at + 8], 0x7FFF_FF00);
            LittleEndian::write_u32(&mut table[at + 8..at + 12], row.first);
            LittleEndian::write_u32(&mut table[at + 12..at + 16], row.count);
            continue;
        }
        let fi = *file_by_path
            .get(&row.path)
            .ok_or("RPF7 file row is missing data")?;
        let file = &files[fi];
        let stored = payload_length(file);
        let stored_field = file.entry.stored_size.unwrap_or(0);
        let off = *offsets.get(&row.path).unwrap();
        let block = off / SECTOR_SIZE;
        if block > 0x7F_FFFF || (stored > 0xFF_FFFF && file.entry.kind != "resource") {
            return Err("RPF7 file exceeds the format's 24-bit size or sector offset limit".into());
        }
        table[at..at + 2].copy_from_slice(&row.name.to_le_bytes());
        let encoded_size = if stored_field == 0 { 0 } else { stored_field };
        let encoded_size = if file.entry.kind == "resource" && stored > 0xFF_FFFF {
            0xFF_FFFF
        } else {
            encoded_size
        };
        table[at + 2..at + 5].copy_from_slice(&(encoded_size as u32).to_le_bytes()[..3]);
        table[at + 5..at + 8].copy_from_slice(&(block as u32).to_le_bytes()[..3]);
        if file.entry.kind == "resource" {
            table[at + 7] |= 0x80;
            LittleEndian::write_u32(
                &mut table[at + 8..at + 12],
                file.entry.resource_system_flags.unwrap_or(0),
            );
            LittleEndian::write_u32(
                &mut table[at + 12..at + 16],
                file.entry.resource_graphics_flags.unwrap_or(0),
            );
        } else {
            let unpacked = u32::try_from(file.entry.size)
                .map_err(|_| "RPF7 file exceeds 4 GB uncompressed size")?;
            LittleEndian::write_u32(&mut table[at + 8..at + 12], unpacked);
            LittleEndian::write_u32(
                &mut table[at + 12..at + 16],
                if file.entry.encoding.as_deref() == Some("encrypted") {
                    1
                } else {
                    0
                },
            );
        }
    }
    let mut header = [0u8; HEADER_LEN];
    header[..4].copy_from_slice(b"RPF7");
    LittleEndian::write_u32(&mut header[4..8], rows.len() as u32);
    LittleEndian::write_u32(&mut header[8..12], names.len() as u32);
    LittleEndian::write_u32(&mut header[12..16], 0x4E45_504F);
    output_file
        .write_all(&header)
        .and_then(|_| output_file.write_all(&table))
        .and_then(|_| output_file.write_all(&names))
        .map_err(|e| e.to_string())?;
    let mut position = (HEADER_LEN + toc_bytes) as u64;
    if position < data_start {
        write_zeros(&mut output_file, data_start - position)?;
        position = data_start;
    }
    let mut buffer = [0u8; 1024 * 1024];
    for file in &files {
        let target = offsets[&file.entry.path];
        if position < target {
            write_zeros(&mut output_file, target - position)?;
        }
        let length = payload_length(file);
        match &file.source {
            Rpf7DataSource::Archive { offset } => {
                let mut source = source_file.try_clone().map_err(|e| e.to_string())?;
                source
                    .seek(SeekFrom::Start(*offset))
                    .map_err(|e| e.to_string())?;
                let stored_size = match &file.source {
                    Rpf7DataSource::Archive { .. } => {
                        file.entry.stored_size.unwrap_or(file.entry.size)
                    }
                    _ => length,
                };
                let mut remain = stored_size;
                while remain > 0 {
                    let n = remain.min(buffer.len() as u64) as usize;
                    source
                        .read_exact(&mut buffer[..n])
                        .map_err(|e| e.to_string())?;
                    output_file
                        .write_all(&buffer[..n])
                        .map_err(|e| e.to_string())?;
                    remain -= n as u64;
                }
            }
            Rpf7DataSource::Disk(path) => {
                let source = File::open(path).map_err(|e| e.to_string())?;
                let copied = std::io::copy(&mut source.take(length), &mut output_file)
                    .map_err(|e| e.to_string())?;
                if copied != length {
                    return Err(format!(
                        "Replacement file changed while rebuilding: expected {length} bytes, copied {copied}."
                    ));
                }
            }
            Rpf7DataSource::Bytes(data) => {
                output_file.write_all(data).map_err(|e| e.to_string())?
            }
        }
        position = target
            .checked_add(length)
            .ok_or("RPF7 output offset overflow")?;
    }
    output_file.flush().map_err(|e| e.to_string())?;
    let _ = file_by_path;
    Ok(output_path.to_owned())
}

fn temporary_output_path(output_path: &str) -> String {
    let id = TEMP_OUTPUT_ID.fetch_add(1, Ordering::Relaxed);
    let parent = Path::new(output_path)
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    parent
        .join(format!(".rpf9studio-{}-{id}.tmp", std::process::id()))
        .to_string_lossy()
        .into_owned()
}

fn publish_repacked_file(temporary_path: &str, output_path: &str) -> Result<(), String> {
    #[cfg(windows)]
    {
        use std::{ffi::OsStr, os::windows::ffi::OsStrExt};
        #[link(name = "kernel32")]
        unsafe extern "system" {
            fn MoveFileExW(existing: *const u16, replacement: *const u16, flags: u32) -> i32;
        }
        let wide = |path: &OsStr| path.encode_wide().chain(Some(0)).collect::<Vec<_>>();
        let source = wide(Path::new(temporary_path).as_os_str());
        let target = wide(Path::new(output_path).as_os_str());
        // MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH. The source archive is
        // never the target (checked before repacking), and publication is atomic.
        let success = unsafe { MoveFileExW(source.as_ptr(), target.as_ptr(), 0x1 | 0x8) };
        if success == 0 {
            return Err(format!(
                "Could not publish rebuilt archive: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs::rename(temporary_path, output_path)
            .map_err(|e| format!("Could not publish rebuilt archive: {e}"))
    }
}

fn finish_repack(
    temporary_path: &str,
    output_path: &str,
    result: Result<(), String>,
) -> Result<String, String> {
    if let Err(error) = result {
        let _ = fs::remove_file(temporary_path);
        return Err(error);
    }
    if let Err(error) = publish_repacked_file(temporary_path, output_path) {
        let _ = fs::remove_file(temporary_path);
        return Err(error);
    }
    Ok(output_path.to_owned())
}

fn rpf9_name_for_path(path: &str, ty: Option<u8>, executable: &Exe) -> (u64, Option<u32>) {
    let lower = path.to_ascii_lowercase().replace('\\', "/");
    let name = ty
        .and_then(|kind| executable.ext(kind))
        .and_then(|extension| lower.strip_suffix(&format!(".{extension}")))
        .unwrap_or(&lower);
    (
        vicerpf_core::hash::name64(name),
        Some(vicerpf_core::hash::joaat(name)),
    )
}

fn repack_rpf9(source_path: &str, output_path: &str, operations: &[PatchOp]) -> Result<(), String> {
    const MAX_RPF9_EDIT_BYTES: u64 = 256 * 1024 * 1024;
    const MAX_RPF9_TOTAL_EDIT_BYTES: u64 = 1024 * 1024 * 1024;
    let session = rpf9_archives()
        .lock()
        .map_err(|_| "RPF9 archive cache is unavailable".to_owned())?
        .get(source_path)
        .cloned()
        .ok_or_else(|| {
            "RPF9 session is unavailable; reopen the archive after selecting its game executable."
                .to_owned()
        })?;
    if session.archive.entries.len() != session.entry_paths.len()
        || session.archive.entries.len() != session.rename_allowed.len()
    {
        return Err("RPF9 paths no longer match the decoded table of contents.".into());
    }

    let mut edits = HashMap::<usize, Rpf9EntryEdit>::new();
    let mut deletions = HashSet::<usize>::new();
    let mut renames = HashMap::<usize, Rpf9Rename>::new();
    let additions = Vec::<Rpf9Change>::new();
    let mut file_additions = Vec::<Rpf9FileChange>::new();
    let mut current_paths = session.entry_paths.clone();
    let mut path_aliases = HashMap::<String, String>::new();
    let mut injected_paths = Vec::new();
    let mut total_edit_bytes = 0u64;

    for operation in operations {
        let requested = normalize_archive_path(&operation.path)?;
        let current_requested = path_aliases
            .iter()
            .filter(|(old, _)| requested.starts_with(&format!("{old}/")))
            .max_by_key(|(old, _)| old.len())
            .map(|(old, current)| format!("{current}{}", &requested[old.len()..]))
            .or_else(|| path_aliases.get(&requested).cloned())
            .unwrap_or_else(|| requested.clone());
        let affected: Vec<usize> = current_paths
            .iter()
            .enumerate()
            .filter_map(|(index, path)| {
                (path == &current_requested || path.starts_with(&format!("{current_requested}/")))
                    .then_some(index)
            })
            .collect();
        match operation.op.as_str() {
            "delete" => {
                if !path_aliases.contains_key(&requested)
                    && !path_aliases.values().any(|path| path == &requested)
                    && session.entry_paths.iter().all(|path| path != &requested)
                    && current_requested == requested
                    && !affected.is_empty()
                {
                    return Err(format!("Cannot delete '{}' by its display label because its original game name is unresolved or ambiguous.", operation.path));
                }
                if affected.is_empty() {
                    return Err(format!(
                        "Could not find RPF9 entry or folder '{}' to delete",
                        operation.path
                    ));
                }
                for index in affected {
                    deletions.insert(index);
                    edits.remove(&index);
                    renames.remove(&index);
                    current_paths[index].clear();
                }
            }
            "rename" => {
                let next = normalize_archive_path(
                    operation
                        .new_path
                        .as_deref()
                        .ok_or("Rename operation is missing newPath")?,
                )?;
                if affected.is_empty() {
                    return Err(format!(
                        "Could not find RPF9 entry or folder '{}' to rename",
                        operation.path
                    ));
                }
                if next.starts_with(&format!("{current_requested}/")) {
                    return Err("A folder cannot be moved inside itself.".into());
                }
                for index in affected {
                    if deletions.contains(&index) {
                        return Err(format!(
                            "RPF9 entry '{}' is already queued for deletion",
                            session.entry_paths[index]
                        ));
                    }
                    if !session.rename_allowed[index] {
                        return Err(format!("Cannot rename '{}' because its original game name is unresolved or ambiguous; load a names database that resolves it first.", session.entry_paths[index]));
                    }
                    let old_path = &current_paths[index];
                    let next_path = if old_path == &current_requested {
                        next.clone()
                    } else {
                        format!("{}{}", next, &old_path[current_requested.len()..])
                    };
                    let game_entry = &session.archive.entries[index];
                    let (name, hash32) =
                        rpf9_name_for_path(&next_path, game_entry.ty, &session.executable);
                    renames.insert(
                        index,
                        Rpf9Rename {
                            index,
                            name,
                            hash32,
                        },
                    );
                    current_paths[index] = next_path.clone();
                    path_aliases.insert(session.entry_paths[index].clone(), next_path);
                }
                let mut alias_updates = Vec::new();
                for (key, value) in &path_aliases {
                    if value == &current_requested
                        || value.starts_with(&format!("{current_requested}/"))
                    {
                        let value = if value == &current_requested {
                            next.clone()
                        } else {
                            format!("{}{}", next, &value[current_requested.len()..])
                        };
                        alias_updates.push((key.clone(), value));
                    }
                }
                for (key, value) in alias_updates {
                    path_aliases.insert(key, value);
                }
                path_aliases.insert(requested, next);
            }
            "replaceFile" | "replaceText" | "replaceBytes" => {
                if affected
                    .iter()
                    .any(|index| current_paths[*index] != current_requested)
                {
                    return Err(
                        "Replacing a folder is not supported; select a file inside it.".into(),
                    );
                }
                if affected.iter().any(|index| {
                    current_paths[*index] == current_requested
                        && (session.archive.entries[*index].ty == Some(0)
                            || session.archive.is_archive(&session.archive.entries[*index]))
                }) {
                    return Err("Replacing a nested RPF9 archive entry is not enabled; edit and export the nested archive separately, then replace the entry.".into());
                }
                let index = affected
                    .iter()
                    .copied()
                    .find(|index| !deletions.contains(index))
                    .ok_or_else(|| {
                        format!("Could not find RPF9 entry '{}' to replace", operation.path)
                    })?;
                let game_entry = &session.archive.entries[index];
                let bytes = match operation.op.as_str() {
                    "replaceFile" => {
                        let path = operation
                            .disk_path
                            .as_deref()
                            .ok_or("Replace operation is missing diskPath")?;
                        let size = fs::metadata(path)
                            .map_err(|e| format!("Could not inspect replacement file {path}: {e}"))?
                            .len();
                        if size > MAX_RPF9_EDIT_BYTES {
                            return Err(
                                "RPF9 replacement files are limited to 256 MiB each.".into()
                            );
                        }
                        read_file_range(path, 0, size)
                            .map_err(|e| format!("Could not read replacement file {path}: {e}"))?
                    }
                    "replaceText" => {
                        let text = operation.text.as_ref().ok_or("Text edit is missing text")?;
                        if text.len() as u64 > MAX_RPF9_EDIT_BYTES {
                            return Err(
                                "RPF9 replacement files are limited to 256 MiB each.".into()
                            );
                        }
                        text.as_bytes().to_vec()
                    }
                    _ => {
                        let mut bytes = session
                            .archive
                            .read(&session.executable, game_entry)
                            .map_err(|e| {
                                format!(
                                    "Could not decode RPF9 entry '{}': {e:#}",
                                    session.entry_paths[index]
                                )
                            })?;
                        if bytes.len() as u64 > MAX_RPF9_EDIT_BYTES {
                            return Err("RPF9 byte edits are limited to 256 MiB per entry; replace the whole file instead.".into());
                        }
                        let at = usize::try_from(operation.offset.unwrap_or(0))
                            .map_err(|_| "Byte edit offset is too large")?;
                        let replacement = operation
                            .bytes
                            .as_deref()
                            .ok_or("Byte edit is missing bytes")?;
                        let end = at
                            .checked_add(replacement.len())
                            .ok_or("Byte edit range overflow")?;
                        if end > bytes.len() {
                            return Err(format!(
                                "Byte edit for '{}' exceeds its current size",
                                operation.path
                            ));
                        }
                        bytes[at..end].copy_from_slice(replacement);
                        bytes
                    }
                };
                if bytes.len() as u64 > MAX_RPF9_EDIT_BYTES {
                    return Err("RPF9 replacement files are limited to 256 MiB each.".into());
                }
                total_edit_bytes = total_edit_bytes.saturating_add(bytes.len() as u64);
                if total_edit_bytes > MAX_RPF9_TOTAL_EDIT_BYTES {
                    return Err(
                        "Combined RPF9 replacement data is limited to 1 GiB per rebuild.".into(),
                    );
                }
                edits.insert(
                    index,
                    Rpf9EntryEdit {
                        index,
                        bytes,
                        raw: game_entry.ty == Some(0),
                    },
                );
            }
            "inject" => {
                let disk = operation
                    .disk_path
                    .as_deref()
                    .ok_or("Inject operation is missing diskPath")?;
                let source = Path::new(disk);
                let metadata = fs::symlink_metadata(source)
                    .map_err(|e| format!("Could not inspect injected file {disk}: {e}"))?;
                if !metadata.file_type().is_file() {
                    return Err("Select a regular file for file injection.".into());
                }
                let files = vec![(String::new(), source.to_path_buf(), metadata.len())];
                if files.is_empty() {
                    return Err("The selected folder contains no regular files to inject.".into());
                }
                let available = 2_000_000usize.saturating_sub(session.archive.entries.len());
                if files.len() > available.saturating_sub(file_additions.len() + additions.len()) {
                    return Err(
                        "The folder would exceed the 2,000,000-entry archive safety limit.".into(),
                    );
                }
                for (relative, file_path, _size) in files {
                    let archive_path = if relative.is_empty() {
                        requested.clone()
                    } else {
                        format!("{requested}/{relative}")
                    };
                    let name = archive_path.rsplit('/').next().unwrap_or(&archive_path);
                    let typed = name.rsplit_once('.').and_then(|(stem, extension)| {
                        let extension = extension.to_ascii_lowercase();
                        (0..=255u8)
                            .find(|kind| session.executable.ext(*kind) == Some(extension.as_str()))
                            .map(|kind| {
                                let full_stem = archive_path
                                    .strip_suffix(&format!(".{extension}"))
                                    .unwrap_or(stem);
                                (full_stem, kind)
                            })
                    });
                    let (hash_name, ty) = typed
                        .map_or((archive_path.as_str(), None), |(stem, kind)| {
                            (stem, Some(kind))
                        });
                    let name_hash = vicerpf_core::hash::name64(hash_name);
                    if session
                        .archive
                        .entries
                        .iter()
                        .any(|entry| entry.name == name_hash && entry.ty == ty)
                        || additions
                            .iter()
                            .any(|entry| entry.name == name_hash && entry.ty == ty)
                        || file_additions
                            .iter()
                            .any(|entry| entry.name == name_hash && entry.ty == ty)
                    {
                        return Err(format!("An RPF9 entry named '{}' already exists (or has an unresolved hash collision).", archive_path));
                    }
                    file_additions.push(Rpf9FileChange {
                        name: name_hash,
                        hash32: Some(vicerpf_core::hash::joaat(hash_name)),
                        ty,
                        path: file_path,
                    });
                    injected_paths.push(archive_path);
                }
            }
            other => return Err(format!("Unsupported patch operation '{other}'")),
        }
    }

    let final_files: Vec<String> = current_paths
        .into_iter()
        .filter(|path| !path.is_empty())
        .chain(injected_paths)
        .collect();
    validate_archive_paths(&final_files, &[])?;
    let renamed_by_index: HashMap<usize, u64> = renames
        .iter()
        .map(|(index, rename)| (*index, rename.name))
        .collect();
    let mut name_types = HashSet::new();
    for (index, entry) in session.archive.entries.iter().enumerate() {
        if deletions.contains(&index) {
            continue;
        }
        let name = renamed_by_index.get(&index).copied().unwrap_or(entry.name);
        if !name_types.insert((name, entry.ty)) {
            return Err(format!(
                "RPF9 rename creates a duplicate name/type hash ({name:016x}, {:?}).",
                entry.ty
            ));
        }
    }
    for addition in &additions {
        if !name_types.insert((addition.name, addition.ty)) {
            return Err(format!(
                "RPF9 injection collides with an existing name/type hash ({:016x}, {:?}).",
                addition.name, addition.ty
            ));
        }
    }
    for addition in &file_additions {
        if !name_types.insert((addition.name, addition.ty)) {
            return Err(format!(
                "RPF9 folder injection collides with an existing name/type hash ({:016x}, {:?}).",
                addition.name, addition.ty
            ));
        }
    }
    let mut renames: Vec<_> = renames.into_values().collect();
    renames.sort_by_key(|item| item.index);
    let mut edits: Vec<_> = edits.into_values().collect();
    edits.sort_by_key(|item| item.index);
    let deletions: Vec<_> = deletions
        .into_iter()
        .map(|index| Rpf9Deletion { index })
        .collect();
    let temporary_path = temporary_output_path(output_path);
    let result = (|| {
        let mut output = File::create(&temporary_path)
            .map_err(|e| format!("Could not create temporary archive: {e}"))?;
        write::rebuild_entries_with_files(
            &session.executable,
            &session.archive,
            additions,
            file_additions,
            edits,
            deletions,
            renames,
            &mut output,
        )
        .map_err(|e| format!("Could not rebuild RPF9 archive: {e:#}"))?;
        output
            .flush()
            .map_err(|e| format!("Could not flush rebuilt archive: {e}"))?;
        let rebuilt = GameArchive::open(&session.executable, Path::new(&temporary_path))
            .map_err(|e| format!("Rebuilt RPF9 archive failed validation: {e:#}"))?;
        if rebuilt.entries.len() > 2_000_000 {
            return Err("Rebuilt RPF9 archive exceeds the supported entry-count limit.".into());
        }
        Ok(())
    })();
    finish_repack(&temporary_path, output_path, result).map(|_| ())
}

pub fn repack_rpf(
    source_path: String,
    output_path: String,
    operations: Vec<PatchOp>,
) -> Result<String, String> {
    let source_canonical = Path::new(&source_path)
        .canonicalize()
        .map_err(|e| e.to_string())?;
    let output = Path::new(&output_path);
    let output_identity = if output.exists() {
        output.canonicalize().map_err(|e| e.to_string())?
    } else {
        let parent = output
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .canonicalize()
            .map_err(|e| e.to_string())?;
        let name = output.file_name().ok_or("Output path has no file name")?;
        parent.join(name)
    };
    #[cfg(windows)]
    let same_archive = source_canonical
        .to_string_lossy()
        .eq_ignore_ascii_case(&output_identity.to_string_lossy());
    #[cfg(not(windows))]
    let same_archive = source_canonical == output_identity;
    if same_archive {
        return Err(
            "Choose a different output path; the source archive is never overwritten.".into(),
        );
    }
    let mut header_file = File::open(&source_path).map_err(|e| e.to_string())?;
    let source_size = header_file.metadata().map_err(|e| e.to_string())?.len();
    let mut header = [0u8; HEADER_LEN];
    if source_size >= HEADER_LEN as u64 {
        header_file
            .read_exact(&mut header)
            .map_err(|e| e.to_string())?;
    }
    if source_size >= HEADER_LEN as u64
        && &header[..4] == b"RPF7"
        && &header[12..16] != CUSTOM_MARKER
    {
        let count = LittleEndian::read_u32(&header[4..8]);
        let names_length = (LittleEndian::read_u32(&header[8..12]) & 0x0FFF_FFFF) as usize;
        let total = HEADER_LEN
            .checked_add(
                (count as usize)
                    .checked_mul(16)
                    .ok_or("RPF7 table size overflow")?,
            )
            .and_then(|n| n.checked_add(names_length))
            .ok_or("RPF7 TOC size overflow")?;
        if count == 0 || count > 2_000_000 || total > MAX_TOC_BYTES || total as u64 > source_size {
            return Err(
                "RPF7 TOC dimensions exceed the supported 64 MB/2 million entry limit.".into(),
            );
        }
        let mut toc = vec![0u8; total];
        header_file
            .seek(SeekFrom::Start(0))
            .map_err(|e| e.to_string())?;
        header_file
            .read_exact(&mut toc)
            .map_err(|e| e.to_string())?;
        let (entries, toc_status) = parse_rpf7_toc(&toc, count, names_length, source_size)?;
        let archive = ArchiveInfo {
            path: source_path.clone(),
            version: "RPF7".into(),
            detected_magic: format_magic(&header),
            raw_container: false,
            read_only: false,
            entry_count: entries.len() as u32,
            toc_size: names_length as u32,
            toc_status,
            entropy: entropy(&toc[HEADER_LEN..]),
            file_size: source_size,
            entries,
            signatures: Vec::new(),
            format_note: "RPF7 archive".into(),
        };
        let temporary_path = temporary_output_path(&output_path);
        let result = repack_rpf7(&source_path, &temporary_path, &archive, &operations);
        return finish_repack(&temporary_path, &output_path, result.map(|_| ()));
    }
    if source_size >= 0x40 && &header[..4] == b"9FPR" {
        drop(header_file);
        return repack_rpf9(&source_path, &output_path, &operations).map(|()| output_path.clone());
    }
    drop(header_file);
    let mut custom_source = File::open(&source_path).map_err(|e| e.to_string())?;
    let mut custom_header = [0u8; HEADER_LEN];
    custom_source
        .read_exact(&mut custom_header)
        .map_err(|e| e.to_string())?;
    if &custom_header[12..16] != CUSTOM_MARKER {
        return Err("This archive does not have a supported decoded TOC. RPF9 Studio archives and decoded Rockstar RPF9 archives can be rebuilt; unsupported or encrypted RPF tables remain inspection-only.".into());
    }
    let count = LittleEndian::read_u32(&custom_header[4..8]);
    let toc_size = LittleEndian::read_u32(&custom_header[8..12]);
    let toc_end = HEADER_LEN
        .checked_add(toc_size as usize)
        .ok_or("RPF9 Studio TOC size overflow")?;
    if toc_size as usize > MAX_TOC_BYTES || toc_end as u64 > source_size {
        return Err("RPF9 Studio TOC exceeds the supported 64 MB limit or file size.".into());
    }
    let mut toc = vec![0u8; toc_size as usize];
    custom_source
        .seek(SeekFrom::Start(HEADER_LEN as u64))
        .map_err(|e| e.to_string())?;
    custom_source
        .read_exact(&mut toc)
        .map_err(|e| format!("Could not read RPF9 Studio TOC: {e}"))?;
    let mut toc_bytes = custom_header.to_vec();
    toc_bytes.extend_from_slice(&toc);
    let entries = parse_custom_toc(&toc_bytes, count, toc_size, source_size)?;
    drop(custom_source);
    let mut items = Vec::new();
    for entry in entries {
        let mut name = entry.path.clone();
        let mut data = StudioWriteData::Archive {
            path: source_path.clone(),
            offset: entry.offset,
            size: entry.size,
        };
        let mut deleted = false;
        for operation in operations.iter().filter(|op| op.path == entry.path) {
            match operation.op.as_str() {
                "delete" => deleted = true,
                "rename" => {
                    let next = operation
                        .new_path
                        .as_ref()
                        .ok_or("Rename operation is missing newPath")?;
                    name = normalize_archive_path(next)?;
                }
                "replaceBytes" => {
                    let mut bytes = data.read_for_edit()?;
                    let at = usize::try_from(operation.offset.unwrap_or(0))
                        .map_err(|_| "Edit offset is too large")?;
                    let replacement = operation
                        .bytes
                        .as_deref()
                        .ok_or("Byte edit is missing bytes")?;
                    let end = at
                        .checked_add(replacement.len())
                        .ok_or("Byte edit range overflow")?;
                    if end > bytes.len() {
                        return Err(format!(
                            "Byte edit for '{}' exceeds its current size",
                            entry.path
                        ));
                    }
                    bytes[at..end].copy_from_slice(replacement);
                    data = StudioWriteData::Bytes(bytes);
                }
                "replaceText" => {
                    data = StudioWriteData::Bytes(
                        operation
                            .text
                            .as_ref()
                            .ok_or("Text edit is missing text")?
                            .as_bytes()
                            .to_vec(),
                    )
                }
                "replaceFile" => {
                    let disk = operation
                        .disk_path
                        .as_ref()
                        .ok_or("Replace operation is missing diskPath")?;
                    let size = fs::metadata(disk)
                        .map_err(|e| format!("Could not inspect replacement file {disk}: {e}"))?
                        .len();
                    data = StudioWriteData::Disk {
                        path: disk.clone(),
                        size,
                    };
                }
                other => return Err(format!("Unsupported patch operation '{other}'")),
            }
        }
        if !deleted {
            let mut updated = entry;
            updated.path = name;
            updated.name = updated
                .path
                .rsplit('/')
                .next()
                .unwrap_or(&updated.path)
                .to_owned();
            updated.size = data.size();
            items.push((updated, data));
        }
    }
    for operation in operations.iter().filter(|op| op.op == "inject") {
        let disk = operation
            .disk_path
            .as_ref()
            .ok_or("Inject operation is missing diskPath")?;
        let path = normalize_archive_path(&operation.path)?;
        let size = fs::metadata(disk)
            .map_err(|e| format!("Could not inspect injected file {disk}: {e}"))?
            .len();
        items.push((
            ArchiveEntry {
                name: path.rsplit('/').next().unwrap_or(&path).to_owned(),
                path,
                kind: "file".into(),
                size,
                offset: 0,
                encoding: None,
                stored_size: None,
                entry_type: None,
                resource_system_flags: None,
                resource_graphics_flags: None,
            },
            StudioWriteData::Disk {
                path: disk.clone(),
                size,
            },
        ));
    }
    let output_paths: Vec<String> = items.iter().map(|(entry, _)| entry.path.clone()).collect();
    validate_archive_paths(&output_paths, &[])?;
    let temporary_path = temporary_output_path(&output_path);
    let result = write_archive_sources(&temporary_path, items);
    finish_repack(&temporary_path, &output_path, result)
}

fn validate_archive_paths(file_paths: &[String], folder_paths: &[String]) -> Result<(), String> {
    let mut files = HashSet::new();
    let mut folders = HashSet::new();
    let mut explicit_folders = HashSet::new();
    for path in folder_paths {
        let normalized = normalize_archive_path(path)?;
        let key = normalized.to_lowercase();
        if !explicit_folders.insert(key.clone()) {
            return Err(format!("Duplicate archive folder path '{path}'"));
        }
        folders.insert(key);
    }
    for path in file_paths {
        let normalized = normalize_archive_path(path)?;
        if normalized != *path || !files.insert(normalized.to_lowercase()) {
            return Err(format!("Invalid or duplicate archive path '{path}'"));
        }
        let mut parent = Path::new(path).parent();
        while let Some(parent_path) = parent {
            let text = parent_path.to_string_lossy().replace('\\', "/");
            if !text.is_empty() {
                folders.insert(text.to_lowercase());
            }
            parent = parent_path.parent();
        }
    }
    if let Some(conflict) = files.intersection(&folders).next() {
        return Err(format!(
            "An archive path is both a file and a folder: '{conflict}'"
        ));
    }
    Ok(())
}

fn collect_folder_files(root: &Path) -> Result<Vec<(String, PathBuf, u64)>, String> {
    let metadata = fs::symlink_metadata(root)
        .map_err(|e| format!("Could not inspect selected folder {}: {e}", root.display()))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err("Select a regular folder (not a symbolic link) to inject.".into());
    }
    fn walk(
        root: &Path,
        current: &Path,
        files: &mut Vec<(String, PathBuf, u64)>,
    ) -> Result<(), String> {
        let mut children = fs::read_dir(current)
            .map_err(|e| format!("Could not read folder {}: {e}", current.display()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("Could not enumerate folder {}: {e}", current.display()))?;
        children.sort_by_key(|entry| entry.file_name());
        for child in children {
            let path = child.path();
            let metadata = fs::symlink_metadata(&path)
                .map_err(|e| format!("Could not inspect {}: {e}", path.display()))?;
            let kind = metadata.file_type();
            if kind.is_symlink() {
                return Err(format!(
                    "Folder injection does not follow symbolic links: {}",
                    path.display()
                ));
            }
            if kind.is_dir() {
                walk(root, &path, files)?;
            } else if kind.is_file() {
                let relative = path
                    .strip_prefix(root)
                    .map_err(|_| "Could not compute a folder-relative path".to_owned())?
                    .to_str()
                    .ok_or_else(|| {
                        format!(
                            "Folder contains a filename that is not valid UTF-8: {}",
                            path.display()
                        )
                    })?
                    .replace('\\', "/");
                let relative = normalize_archive_path(&relative)?;
                files.push((relative, path, metadata.len()));
                if files.len() > 2_000_000 {
                    return Err("Folder contains more than the supported 2,000,000 files.".into());
                }
            } else {
                return Err(format!(
                    "Folder contains an unsupported filesystem object: {}",
                    path.display()
                ));
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    walk(root, root, &mut files)?;
    Ok(files)
}

fn normalize_archive_path(path: &str) -> Result<String, String> {
    let normalized = path.replace('\\', "/");
    if normalized.is_empty()
        || normalized.starts_with('/')
        || normalized.split('/').any(|part| {
            part.is_empty()
                || part == "."
                || part == ".."
                || part.ends_with(' ')
                || part.ends_with('.')
                || part.chars().any(|ch| ch.is_control() || ch == ':')
        })
    {
        return Err(format!("Invalid archive path '{path}'"));
    }
    Ok(normalized)
}

fn make_entry(path: &str, kind: &str, data: &[u8]) -> (ArchiveEntry, Vec<u8>) {
    let path = path.to_owned();
    let entry = ArchiveEntry {
        name: path.rsplit('/').next().unwrap_or(&path).to_owned(),
        path,
        kind: kind.to_owned(),
        size: data.len() as u64,
        offset: 0,
        encoding: None,
        stored_size: None,
        entry_type: None,
        resource_system_flags: None,
        resource_graphics_flags: None,
    };
    (entry, data.to_vec())
}

fn make_dds() -> Vec<u8> {
    let mut dds = vec![0u8; 128];
    dds[..4].copy_from_slice(b"DDS ");
    LittleEndian::write_u32(&mut dds[4..8], 124);
    LittleEndian::write_u32(&mut dds[8..12], 0x100F);
    LittleEndian::write_u32(&mut dds[12..16], 4);
    LittleEndian::write_u32(&mut dds[16..20], 4);
    LittleEndian::write_u32(&mut dds[20..24], 16);
    LittleEndian::write_u32(&mut dds[76..80], 32);
    LittleEndian::write_u32(&mut dds[80..84], 0x41);
    LittleEndian::write_u32(&mut dds[88..92], 32);
    LittleEndian::write_u32(&mut dds[92..96], 0x000000FF);
    LittleEndian::write_u32(&mut dds[96..100], 0x0000FF00);
    LittleEndian::write_u32(&mut dds[100..104], 0x00FF0000);
    LittleEndian::write_u32(&mut dds[104..108], 0xFF000000);
    LittleEndian::write_u32(&mut dds[108..112], 0x1000);
    let colors = [
        [40, 125, 210, 255],
        [48, 140, 220, 255],
        [25, 90, 175, 255],
        [80, 160, 230, 255],
    ];
    for color in colors.into_iter().cycle().take(16) {
        dds.extend_from_slice(&color);
    }
    dds
}

fn make_wav() -> Vec<u8> {
    let sample_rate = 8000u32;
    let samples = 8000usize;
    let data_size = (samples * 2) as u32;
    let mut wav = Vec::with_capacity(44 + data_size as usize);
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(36 + data_size).to_le_bytes());
    wav.extend_from_slice(b"WAVEfmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&1u16.to_le_bytes());
    wav.extend_from_slice(&sample_rate.to_le_bytes());
    wav.extend_from_slice(&(sample_rate * 2).to_le_bytes());
    wav.extend_from_slice(&2u16.to_le_bytes());
    wav.extend_from_slice(&16u16.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_size.to_le_bytes());
    for i in 0..samples {
        let t = i as f64 / sample_rate as f64;
        let fade = (1.0 - i as f64 / samples as f64).max(0.0);
        let value = (f64::sin(t * std::f64::consts::TAU * 440.0) * 5000.0 * fade) as i16;
        wav.extend_from_slice(&value.to_le_bytes());
    }
    wav
}

pub fn generate_sample_rpf9(output_path: String) -> Result<String, String> {
    if let Some(parent) = Path::new(&output_path).parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
    }
    let pso = [b"PSIN".as_slice(), &[1, 0, 0, 0], b"SYNTHETIC-PSO-CONFIG\0"].concat();
    let nested_items = vec![make_entry(
        "nested/readme.txt",
        "file",
        b"Nested RPF9 sample archive\n",
    )];
    let nested_tmp = format!("{}.nested.tmp", output_path);
    write_archive(&nested_tmp, nested_items)?;
    let nested_data = fs::read(&nested_tmp).map_err(|e| e.to_string())?;
    let _ = fs::remove_file(&nested_tmp);
    let items = vec![
        make_entry("config/settings.xml", "file", b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<settings><quality value=\"high\"/><shadow enabled=\"true\"/></settings>\n"),
        make_entry("config/manifest.json", "file", b"{\n  \"name\": \"RPF9 Studio sample\",\n  \"version\": 9,\n  \"assets\": [\"textures/ui.dds\", \"audio/theme.wav\"]\n}\n"),
        make_entry("config/scene.pso", "file", &pso),
        make_entry("textures/ui.dds", "file", &make_dds()),
        make_entry("audio/theme.wav", "file", &make_wav()),
        make_entry("archives/nested.rpf", "archive", &nested_data),
    ];
    write_archive(&output_path, items)?;
    Ok(output_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_file(name: &str) -> String {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir()
            .join(format!("rpf9-studio-{nonce}-{name}"))
            .to_string_lossy()
            .into_owned()
    }

    #[test]
    fn local_folder_explorer_lists_and_reads_files_without_following_symlinks() {
        let root = temp_file("local-folder-view");
        fs::create_dir_all(Path::new(&root).join("nested")).unwrap();
        fs::write(Path::new(&root).join("hello.txt"), b"hello from disk").unwrap();
        fs::write(Path::new(&root).join("nested").join("empty.bin"), []).unwrap();
        let info = open_disk_folder(root.clone()).unwrap();
        assert_eq!(info.version, "Folder");
        assert!(info.read_only);
        assert_eq!(info.entries.len(), 2);
        let hello = info.entries.iter().find(|entry| entry.path == "hello.txt").unwrap();
        assert_eq!(read_folder_file(root.clone(), hello.path.clone(), 6, 4).unwrap(), b"from");
        assert!(read_folder_file(root.clone(), "../outside".into(), 0, 1).is_err());
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn names_candidate_accepts_common_local_list_formats() {
        assert_eq!(
            names_candidate("data/ui/menu.xml\tViceViewerVI"),
            Some("data/ui/menu.xml")
        );
        assert_eq!(
            names_candidate("0x0123456789abcdef data/maps/map.rpf"),
            Some("data/maps/map.rpf")
        );
        assert_eq!(
            names_candidate("data/maps/map.rpf"),
            Some("data/maps/map.rpf")
        );
        assert_eq!(names_candidate("# generated names list"), None);
        assert_eq!(names_candidate("   "), None);
    }

    #[test]
    fn loads_gzip_name_list_and_ignores_source_columns() {
        let path = temp_file("names.txt.gz");
        let file = File::create(&path).unwrap();
        let mut encoder = flate2::write::GzEncoder::new(file, flate2::Compression::default());
        encoder
            .write_all(b"data/ui/menu.xml\tViceViewerVI\n0x0123456789abcdef data/maps/map.rpf\n")
            .unwrap();
        encoder.finish().unwrap();
        let names = load_rpf9_names_file(Path::new(&path)).unwrap();
        assert!(names.len() >= 2);
        assert_eq!(
            names.get(vicerpf_core::hash::name64("data/ui/menu.xml")),
            Some("data/ui/menu.xml")
        );
        assert_eq!(
            names.get(vicerpf_core::hash::name64("data/ui/menu")),
            Some("data/ui/menu")
        );
        assert_eq!(
            names.get(vicerpf_core::hash::name64("data/maps/map.rpf")),
            Some("data/maps/map.rpf")
        );
        assert_eq!(
            names.get(vicerpf_core::hash::name64("data/maps/map")),
            Some("data/maps/map")
        );
        let _ = fs::remove_file(path);
    }

    #[test]
    fn bundled_names_database_loads() {
        let names = load_bundled_rpf9_names().unwrap();
        assert!(names.len() > 1_000_000);
    }

    #[test]
    fn open_rpf7_table_exposes_nested_folders_and_files() {
        let path = temp_file("open-rpf7.rpf");
        let names = b"\0resources\0model.ydr\0";
        let mut bytes = vec![0u8; 516];
        bytes[..4].copy_from_slice(b"RPF7");
        LittleEndian::write_u32(&mut bytes[4..8], 3);
        LittleEndian::write_u32(&mut bytes[8..12], names.len() as u32);
        LittleEndian::write_u32(&mut bytes[12..16], 0x4E45_504F);
        // Root owns the resources directory; resources owns model.ydr.
        LittleEndian::write_u32(&mut bytes[16..20], 0);
        LittleEndian::write_u32(&mut bytes[20..24], 0x7FFF_FF00);
        LittleEndian::write_u32(&mut bytes[24..28], 1);
        LittleEndian::write_u32(&mut bytes[28..32], 1);
        LittleEndian::write_u32(&mut bytes[32..36], 1);
        LittleEndian::write_u32(&mut bytes[36..40], 0x7FFF_FF00);
        LittleEndian::write_u32(&mut bytes[40..44], 2);
        LittleEndian::write_u32(&mut bytes[44..48], 1);
        bytes[48..50].copy_from_slice(&11u16.to_le_bytes());
        bytes[50..53].copy_from_slice(&[0, 0, 0]);
        bytes[53..56].copy_from_slice(&[1, 0, 0]);
        LittleEndian::write_u32(&mut bytes[56..60], 4);
        bytes[64..64 + names.len()].copy_from_slice(names);
        bytes[512..516].copy_from_slice(b"YDR!");
        fs::write(&path, &bytes).unwrap();
        let archive = open_rpf(path.clone()).unwrap();
        assert_eq!(archive.toc_status, "OPEN");
        assert_eq!(archive.entries.len(), 2);
        assert!(archive
            .entries
            .iter()
            .any(|entry| entry.path == "resources" && entry.kind == "folder"));
        let model = archive
            .entries
            .iter()
            .find(|entry| entry.path == "resources/model.ydr")
            .unwrap();
        assert_eq!(model.size, 4);
        assert_eq!(
            read_entry(
                path.clone(),
                model.offset,
                model.size,
                model.stored_size,
                model.encoding.clone()
            )
            .unwrap(),
            b"YDR!"
        );
        let extracted = temp_file("extracted-model.ydr");
        extract_entry_file(
            path.clone(),
            model.offset,
            model.size,
            model.stored_size,
            model.encoding.clone(),
            extracted.clone(),
        )
        .unwrap();
        assert_eq!(fs::read(&extracted).unwrap(), b"YDR!");

        let output = temp_file("edited-open-rpf7.rpf");
        repack_rpf(
            path.clone(),
            output.clone(),
            vec![
                PatchOp {
                    op: "rename".into(),
                    path: "resources".into(),
                    new_path: Some("assets".into()),
                    offset: None,
                    bytes: None,
                    text: None,
                    disk_path: None,
                },
                PatchOp {
                    op: "replaceText".into(),
                    path: "resources/model.ydr".into(),
                    new_path: None,
                    offset: None,
                    bytes: None,
                    text: Some("RENAMED AND REPLACED".into()),
                    disk_path: None,
                },
            ],
        )
        .unwrap();
        let rebuilt = open_rpf(output.clone()).unwrap();
        assert_eq!(rebuilt.toc_status, "OPEN");
        assert!(rebuilt
            .entries
            .iter()
            .any(|entry| entry.path == "assets/model.ydr"));
        let rebuilt_model = rebuilt
            .entries
            .iter()
            .find(|entry| entry.path == "assets/model.ydr")
            .unwrap();
        assert_eq!(
            read_entry(
                output.clone(),
                rebuilt_model.offset,
                rebuilt_model.size,
                rebuilt_model.stored_size,
                rebuilt_model.encoding.clone()
            )
            .unwrap(),
            b"RENAMED AND REPLACED"
        );
        let injected_source = temp_file("rpf7-injected.txt");
        let injected_output = temp_file("rpf7-delete-inject.rpf");
        fs::write(&injected_source, b"new RPF7 payload").unwrap();
        repack_rpf(
            path.clone(),
            injected_output.clone(),
            vec![
                PatchOp {
                    op: "delete".into(),
                    path: "resources".into(),
                    new_path: None,
                    offset: None,
                    bytes: None,
                    text: None,
                    disk_path: None,
                },
                PatchOp {
                    op: "inject".into(),
                    path: "new/deep/file.txt".into(),
                    new_path: None,
                    offset: None,
                    bytes: None,
                    text: None,
                    disk_path: Some(injected_source.clone()),
                },
            ],
        )
        .unwrap();
        let injected_archive = open_rpf(injected_output.clone()).unwrap();
        assert!(!injected_archive
            .entries
            .iter()
            .any(|entry| entry.path.starts_with("resources/")));
        let injected_entry = injected_archive
            .entries
            .iter()
            .find(|entry| entry.path == "new/deep/file.txt")
            .unwrap();
        assert_eq!(
            read_entry(
                injected_output.clone(),
                injected_entry.offset,
                injected_entry.size,
                injected_entry.stored_size,
                injected_entry.encoding.clone(),
            )
            .unwrap(),
            b"new RPF7 payload"
        );

        let edited = temp_file("replaced-open-rpf7.rpf");
        repack_rpf(
            path.clone(),
            edited.clone(),
            vec![PatchOp {
                op: "replaceText".into(),
                path: "resources/model.ydr".into(),
                new_path: None,
                offset: None,
                bytes: None,
                text: Some("EDIT".into()),
                disk_path: None,
            }],
        )
        .unwrap();
        let edited_archive = open_rpf(edited.clone()).unwrap();
        let edited_model = edited_archive
            .entries
            .iter()
            .find(|entry| entry.path == "resources/model.ydr")
            .unwrap();
        assert_eq!(
            read_entry(
                edited.clone(),
                edited_model.offset,
                edited_model.size,
                edited_model.stored_size,
                edited_model.encoding.clone()
            )
            .unwrap(),
            b"EDIT"
        );
        let _ = fs::remove_file(path);
        let _ = fs::remove_file(output);
        let _ = fs::remove_file(edited);
        let _ = fs::remove_file(extracted);
        let _ = fs::remove_file(injected_source);
        let _ = fs::remove_file(injected_output);
    }

    #[test]
    fn replacing_rpf7_resource_writes_a_regular_file_entry() {
        let source = temp_file("resource.rpf");
        let replacement = temp_file("replacement.ydr");
        let output = temp_file("resource-replaced.rpf");
        let names = b"\0model.ydr\0";
        let mut bytes = vec![0u8; 516];
        bytes[..4].copy_from_slice(b"RPF7");
        LittleEndian::write_u32(&mut bytes[4..8], 2);
        LittleEndian::write_u32(&mut bytes[8..12], names.len() as u32);
        LittleEndian::write_u32(&mut bytes[12..16], 0x4E45_504F);
        LittleEndian::write_u32(&mut bytes[20..24], 0x7FFF_FF00);
        LittleEndian::write_u32(&mut bytes[24..28], 1);
        LittleEndian::write_u32(&mut bytes[28..32], 1);
        bytes[32..34].copy_from_slice(&1u16.to_le_bytes());
        bytes[34..37].copy_from_slice(&[4, 0, 0]);
        bytes[37..40].copy_from_slice(&[1, 0, 0x80]);
        LittleEndian::write_u32(&mut bytes[40..44], 0x1234);
        LittleEndian::write_u32(&mut bytes[44..48], 0x5678);
        bytes[48..48 + names.len()].copy_from_slice(names);
        bytes[512..516].copy_from_slice(b"YDR!");
        fs::write(&source, bytes).unwrap();
        fs::write(&replacement, b"replacement model data").unwrap();

        let original = open_rpf(source.clone()).unwrap();
        let entry = original
            .entries
            .iter()
            .find(|entry| entry.path == "model.ydr")
            .unwrap();
        assert_eq!(entry.kind, "resource");
        repack_rpf(
            source.clone(),
            output.clone(),
            vec![PatchOp {
                op: "replaceFile".into(),
                path: entry.path.clone(),
                new_path: None,
                offset: None,
                bytes: None,
                text: None,
                disk_path: Some(replacement.clone()),
            }],
        )
        .unwrap();
        let rebuilt = open_rpf(output.clone()).unwrap();
        let replaced = rebuilt
            .entries
            .iter()
            .find(|item| item.path == "model.ydr")
            .unwrap();
        assert_eq!(replaced.kind, "file");
        assert_eq!(
            read_entry(
                output.clone(),
                replaced.offset,
                replaced.size,
                replaced.stored_size,
                replaced.encoding.clone()
            )
            .unwrap(),
            b"replacement model data"
        );
        let _ = fs::remove_file(source);
        let _ = fs::remove_file(replacement);
        let _ = fs::remove_file(output);
    }

    #[test]
    fn sample_archive_reads_and_repacked_edits_round_trip() {
        let source = temp_file("source.rpf");
        let output = temp_file("edited.rpf");
        let inject = temp_file("injected.txt");
        generate_sample_rpf9(source.clone()).unwrap();
        fs::write(&inject, b"injected payload").unwrap();

        let info = open_rpf(source.clone()).unwrap();
        assert_eq!(info.toc_status, "OPEN");
        assert_eq!(info.version, "RPF9");
        assert!(
            !info.raw_container,
            "decoded Studio TOC must enable edit controls"
        );
        assert_eq!(info.entries.len(), 6);
        let original_bytes = fs::read(&source).unwrap();
        assert!(repack_rpf(source.clone(), source.clone(), Vec::new()).is_err());
        assert_eq!(fs::read(&source).unwrap(), original_bytes);
        let nested = info
            .entries
            .iter()
            .find(|entry| entry.path == "archives/nested.rpf")
            .unwrap();
        let nested_info = open_nested_archive(
            source.clone(),
            nested.offset,
            nested.size,
            nested.stored_size,
            nested.encoding.clone(),
        )
        .unwrap();
        assert_eq!(nested_info.toc_status, "OPEN");
        assert!(nested_info
            .entries
            .iter()
            .any(|entry| entry.path == "nested/readme.txt"));
        close_nested_archive(nested_info.path).unwrap();

        let xml = info
            .entries
            .iter()
            .find(|entry| entry.path == "config/settings.xml")
            .unwrap();
        let original = read_slice(source.clone(), xml.offset, xml.size as usize).unwrap();
        assert!(String::from_utf8(original).unwrap().contains("quality"));

        let operations = vec![
            PatchOp {
                op: "replaceText".into(),
                path: "config/settings.xml".into(),
                new_path: None,
                offset: None,
                bytes: None,
                text: Some("<settings><quality value=\"custom\"/></settings>".into()),
                disk_path: None,
            },
            PatchOp {
                op: "inject".into(),
                path: "docs/injected.txt".into(),
                new_path: None,
                offset: None,
                bytes: None,
                text: None,
                disk_path: Some(inject.clone()),
            },
            PatchOp {
                op: "rename".into(),
                path: "config/manifest.json".into(),
                new_path: Some("config/renamed.json".into()),
                offset: None,
                bytes: None,
                text: None,
                disk_path: None,
            },
            PatchOp {
                op: "delete".into(),
                path: "config/scene.pso".into(),
                new_path: None,
                offset: None,
                bytes: None,
                text: None,
                disk_path: None,
            },
        ];
        repack_rpf(source.clone(), output.clone(), operations).unwrap();
        let rebuilt = open_rpf(output.clone()).unwrap();
        assert_eq!(rebuilt.toc_status, "OPEN");
        assert_eq!(rebuilt.entries.len(), 6);
        assert!(rebuilt
            .entries
            .iter()
            .any(|entry| entry.path == "config/renamed.json"));
        assert!(!rebuilt
            .entries
            .iter()
            .any(|entry| entry.path == "config/scene.pso"));
        let edited_xml = rebuilt
            .entries
            .iter()
            .find(|entry| entry.path == "config/settings.xml")
            .unwrap();
        let text = read_slice(output.clone(), edited_xml.offset, edited_xml.size as usize).unwrap();
        assert_eq!(
            String::from_utf8(text).unwrap(),
            "<settings><quality value=\"custom\"/></settings>"
        );
        let injected = rebuilt
            .entries
            .iter()
            .find(|entry| entry.path == "docs/injected.txt")
            .unwrap();
        assert_eq!(
            read_slice(output.clone(), injected.offset, injected.size as usize).unwrap(),
            b"injected payload"
        );

        let _ = fs::remove_file(source);
        let _ = fs::remove_file(output);
        let _ = fs::remove_file(inject);
    }

    #[test]
    fn rpf9_folder_rename_delete_and_replace_rebuild_to_a_separate_archive() {
        let seed = temp_file("game-rpf9-seed.rpf");
        let source = temp_file("game-rpf9-source.rpf");
        let output = temp_file("game-rpf9-edited.rpf");
        let executable = Arc::new(Exe::empty());
        let columns = [
            (vicerpf_core::rpf::COL_LOC, 24),
            (COL_NAME, 8),
            (vicerpf_core::rpf::COL_HASH32, 4),
            (vicerpf_core::rpf::COL_CHUNKS, 8),
        ];
        write::empty_archive(Path::new(&seed), &columns);
        let empty = GameArchive::open(&executable, Path::new(&seed)).unwrap();
        let hash = |path: &str| vicerpf_core::hash::name64(path);
        write::rebuild(
            &executable,
            &empty,
            vec![
                Rpf9Change {
                    name: hash("folder/file.txt"),
                    hash32: Some(vicerpf_core::hash::joaat("folder/file.txt")),
                    ty: None,
                    bytes: b"old content".to_vec(),
                    raw: false,
                },
                Rpf9Change {
                    name: hash("folder/remove.txt"),
                    hash32: Some(vicerpf_core::hash::joaat("folder/remove.txt")),
                    ty: None,
                    bytes: b"remove me".to_vec(),
                    raw: false,
                },
            ],
            &mut File::create(&source).unwrap(),
        )
        .unwrap();
        let archive = GameArchive::open(&executable, Path::new(&source)).unwrap();
        let archive_paths = vec!["folder/file.txt".to_owned(), "folder/remove.txt".to_owned()];
        assert_eq!(archive.entries.len(), archive_paths.len());
        rpf9_archives().lock().unwrap().insert(
            source.clone(),
            Arc::new(Rpf9Session {
                executable,
                archive,
                rename_allowed: vec![true; archive_paths.len()],
                entry_paths: archive_paths,
            }),
        );
        let replacement = temp_file("game-rpf9-replacement.txt");
        fs::write(&replacement, b"new content").unwrap();
        let operations = vec![
            PatchOp {
                op: "rename".into(),
                path: "folder".into(),
                new_path: Some("renamed".into()),
                offset: None,
                bytes: None,
                text: None,
                disk_path: None,
            },
            PatchOp {
                op: "replaceFile".into(),
                path: "folder/file.txt".into(),
                new_path: None,
                offset: None,
                bytes: None,
                text: None,
                disk_path: Some(replacement.clone()),
            },
            PatchOp {
                op: "delete".into(),
                path: "renamed/remove.txt".into(),
                new_path: None,
                offset: None,
                bytes: None,
                text: None,
                disk_path: None,
            },
        ];
        repack_rpf9(&source, &output, &operations).unwrap();
        assert!(Path::new(&source).exists());
        let rebuilt = GameArchive::open(&Exe::empty(), Path::new(&output)).unwrap();
        assert_eq!(rebuilt.entries.len(), 1);
        let kept = rebuilt
            .entries
            .iter()
            .find(|entry| entry.name == hash("renamed/file.txt"))
            .unwrap();
        assert_eq!(rebuilt.read(&Exe::empty(), kept).unwrap(), b"new content");
        rpf9_archives().lock().unwrap().remove(&source);
        let _ = fs::remove_file(seed);
        let _ = fs::remove_file(source);
        let _ = fs::remove_file(output);
        let _ = fs::remove_file(replacement);
    }

    #[test]
    fn large_entries_refuse_memory_edits_before_reading() {
        let source = StudioWriteData::Disk {
            path: "unused-large-entry.bin".into(),
            size: MAX_IN_MEMORY_EDIT_BYTES + 1,
        };
        assert!(source
            .read_for_edit()
            .unwrap_err()
            .contains("64 MiB per entry"));
    }

    #[test]
    fn rejects_unsafe_and_duplicate_archive_paths() {
        assert!(normalize_archive_path("../escape.txt").is_err());
        assert!(normalize_archive_path("folder/../escape.txt").is_err());
        assert!(normalize_archive_path("C:/escape.txt").is_err());
        assert!(validate_archive_paths(&["A/file.txt".into(), "a/FILE.txt".into()], &[]).is_err());
        assert!(validate_archive_paths(&["folder".into(), "folder/file.txt".into()], &[]).is_err());
    }

    #[test]
    fn recognizes_both_magic_orders_and_prefixed_console_signatures() {
        assert_eq!(magic_version(b"RPF9"), Some("RPF9".into()));
        assert!(has_reversed_console_magic(b"9FPR"));
        assert!(!has_reversed_console_magic(b"RPF9"));
        assert_eq!(magic_version(b"9FPR"), Some("RPF9".into()));
        let mut prefixed = vec![0xA5; 96];
        prefixed.extend_from_slice(b"9FPR");
        assert_eq!(scan_header_signature(&prefixed), Some((96, "RPF9".into())));
    }

    #[test]
    fn obfuscated_console_header_opens_as_raw_with_carved_chunks() {
        let reversed_path = temp_file("reversed-console-header.rpf");
        let mut reversed_bytes = b"9FPR".to_vec();
        reversed_bytes.extend_from_slice(&[0u8; 48]);
        fs::write(&reversed_path, &reversed_bytes).unwrap();
        let reversed = open_rpf(reversed_path.clone()).unwrap();
        assert!(reversed.raw_container);
        assert!(reversed.read_only);
        assert_eq!(reversed.version, "RPF9");
        assert_eq!(reversed.detected_magic, "39 46 50 52");
        assert_eq!(reversed.toc_status, "KEY REQUIRED");
        assert!(reversed
            .format_note
            .contains("matching game_scarlett_master.exe"));
        let _ = fs::remove_file(reversed_path);

        let path = temp_file("console-container.rpf");
        let mut bytes = vec![0xC3, 0xD7, 0x91, 0xEE];
        bytes.extend_from_slice(&[0u8; 128]);
        bytes.extend_from_slice(b"9FPR");
        bytes.extend_from_slice(&[0u8; 12]);
        bytes.extend_from_slice(b"DDS ");
        bytes.extend_from_slice(&[0x7Fu8; 32]);
        fs::write(&path, &bytes).unwrap();

        let info = open_rpf(path.clone()).unwrap();
        assert!(info.raw_container);
        assert_eq!(info.detected_magic, "C3 D7 91 EE");
        assert_eq!(info.toc_status, "RAW / ENCRYPTED");
        assert_eq!(info.version, "RPF9");
        assert_eq!(info.entries[0].path, "Raw Archive Payload (Full File)");
        assert_eq!(info.entries[0].offset, 0);
        assert_eq!(info.entries[0].size, bytes.len() as u64);
        assert!(info
            .entries
            .iter()
            .any(|entry| entry.name.starts_with("RPF9 (reversed)")));
        assert!(info
            .entries
            .iter()
            .any(|entry| entry.name.starts_with("DDS texture")));
        let raw = read_slice(
            path.clone(),
            info.entries[0].offset,
            info.entries[0].size as usize,
        )
        .unwrap();
        assert_eq!(raw, bytes);
        let extracted = temp_file("extracted-console-container.bin");
        extract_slice(
            path.clone(),
            info.entries[0].offset,
            info.entries[0].size,
            extracted.clone(),
        )
        .unwrap();
        assert_eq!(fs::read(&extracted).unwrap(), bytes);
        let _ = fs::remove_file(extracted);
        let _ = fs::remove_file(path);
    }
}
