//! Rebuilding archives with entries replaced or added.
//!
//! The executable holds only the decrypting direction of the TOC keys, so a rebuilt TOC is written in
//! the clear (header +0x2E = 0) and without chunk 1, which is what makes the game decrypt the rest of a
//! TOC (0x1408EC210). Entries left alone keep their stored bytes and column values; only their
//! location changes, and the arrays of the array columns (`rpf::ARRAY_COLUMNS`) are copied as they are
//! with their offsets rewritten; an archive with a column that may point elsewhere into its TOC is
//! refused (`rpf::array_runs`). New contents are stored, unencrypted, in the form of the entry they
//! replace (`Form`). A replaced entry keeps every column but the cipher, the chunk table (written
//! anew) and the trailer digest (a function of the old contents; its hash is nowhere in the
//! executable, so the game never reads it). The column set stays the archive's own. Header +0x0C is
//! written as 0: it gives the length of a block after the last entry, encrypted under key 0x10000003
//! that the executable does not hold, and that block is not written. Header +0x28 is kept. The old
//! signature (chunk 6) is kept but no longer matches: the game loads the archive only with its
//! signature check off (tools/modloader).

use crate::exe::Exe;
use crate::rpf::{
    align, array_runs, chunk_word, rd16, rd32, rd64, Archive, Chunk, Header, RawValues, COL_CHUNKS,
    COL_CIPHER, COL_DIGEST, COL_HASH32, COL_LOC, COL_LOC_ALT, COL_LOC_RSC, COL_NAME,
};
use anyhow::{bail, ensure, Context, Result};
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;

/// New contents for the entry named `name` of type `ty` (replacing it, or added when there is none).
pub struct Change {
    pub name: u64,
    pub hash32: Option<u32>,
    pub ty: Option<u8>,
    pub bytes: Vec<u8>,
    /// store the chunks as they are, uncompressed (nested archives, mod live); a resource still gets
    /// its 16 zero bytes and its chunk table
    pub raw: bool,
}

/// Add a file without loading its contents into memory. The file is streamed into the rebuilt archive.
pub struct FileChange {
    pub name: u64,
    pub hash32: Option<u32>,
    pub ty: Option<u8>,
    pub path: PathBuf,
}

/// Replace one entry by its stable row index.
pub struct EntryEdit {
    pub index: usize,
    pub bytes: Vec<u8>,
    pub raw: bool,
}

/// Remove one entry by its stable row index.
#[derive(Clone, Copy)]
pub struct Deletion {
    pub index: usize,
}

/// Rename one entry without decoding or repacking its payload.
#[derive(Clone, Copy)]
pub struct Rename {
    pub index: usize,
    pub name: u64,
    pub hash32: Option<u32>,
}

const CHUNK: usize = 0x10000;

/// The zero bytes every resource of the game's archives has ahead of its chunks.
const LEAD: usize = 16;

/// How an entry's contents are stored. The game reads an entry by its kind, so new contents take the
/// form of the entry they replace: a resource stored as a file, or a sound given a chunk table, does
/// not load.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Form {
    /// as they are, without a chunk table (sounds, nested archives)
    Plain,
    /// one raw deflate stream, without a chunk table (the 161 entries whose location has the deflate
    /// flag; never given to an added entry)
    Deflate,
    /// 64 KB chunks, zlib or stored (ordinary files), under descriptors of this format: 3, or 4 in the
    /// eight nested archives of levels.rpf whose every table is of format 4, where a file
    /// larger than 64 KB is refused
    Chunks(u8),
    /// 16 zero bytes, then a chunk per piece of each memory block, zlib or stored, under descriptors of
    /// this format: 2, or 4 in those eight archives
    Resource(u8),
}

fn form_of(e: &crate::rpf::Entry, raw: &RawValues) -> Form {
    // The game reads an entry without a chunk table as one deflate stream when the byte after the type
    // byte of its location is 1 (0x1400F62E0); it is 1 on 161 entries and 0 on the other 1,254,878.
    let deflate = raw
        .iter()
        .any(|(c, v)| *c == COL_LOC && v[6] == 1 || *c == COL_LOC_ALT && v[0xF] == 1);
    if raw.iter().any(|r| r.0 == COL_LOC_RSC) {
        Form::Resource(e.chunk_fmt)
    } else if e.chunk_fmt != 0 {
        Form::Chunks(e.chunk_fmt)
    } else if deflate {
        Form::Deflate
    } else {
        Form::Plain
    }
}

/// The chunks the game's archives store a resource block of `len` bytes in: pieces of `cap` bytes,
/// then the rest's whole 64 KiB part, then what remains ([262144, 4096] for 266,240 bytes). `cap` is
/// 32 MiB under format-2 tables and 8 MiB under format-4 ones; all 1,153,560 resources of 1.0.2.1 are
/// cut so (1,139,128 under format 2, 14,432 under format 4). The game builds a resource's memory from
/// the two size words of its location alone (0x144EFC910, 0x144EFCAA0): at most four blocks, of
/// virtual & 0x7FFF0000, virtual & 0xFFF0, physical & 0xFFFF0000 and physical & 0xFFF0 bytes. It pours
/// the chunks into them in table order and starts the next block when one is full (0x1428C97C0), so
/// the chunks must fill each block exactly, and none may cross the end of a block's 64 KiB part. Pieces
/// of `cap` bytes share one block.
fn block_chunks(mut len: usize, cap: usize, out: &mut Vec<usize>) {
    while len >= cap {
        out.push(cap);
        len -= cap;
    }
    for part in [len & !0xFFFF, len & 0xFFFF] {
        if part != 0 {
            out.push(part);
        }
    }
}

fn zlib(piece: &[u8]) -> Result<Vec<u8>> {
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    z.write_all(piece)?;
    Ok(z.finish()?)
}

/// A chunk's codec and stored bytes: zlib (3) when `compress` and that is smaller, else the bytes as
/// they are (0), which is how the game's own archives choose for files and resources alike.
fn pack(piece: &[u8], compress: bool) -> Result<(u8, Vec<u8>)> {
    if compress {
        let z = zlib(piece)?;
        if z.len() < piece.len() {
            return Ok((3, z));
        }
    }
    Ok((0, piece.to_vec()))
}

/// Appends a chunk's stored bytes (padded to 16) to `out`, whose first `lead` bytes come before the
/// chunks, and its descriptor to `table`.
fn push_chunk(
    out: &mut Vec<u8>,
    lead: usize,
    table: &mut Vec<u64>,
    data: &[u8],
    size: usize,
    codec: u8,
    fmt: u8,
) -> Result<()> {
    let pad = align(data.len(), 16) - data.len();
    table.push(chunk_word(
        &Chunk {
            stored: data.len() as u32,
            pad: pad as u32,
            size: size as u32,
            codec,
        },
        fmt,
        (out.len() - lead) as u64,
    )?);
    out.extend_from_slice(data);
    out.resize(out.len() + pad, 0);
    Ok(())
}

/// `bytes` as the game's archives hold an ordinary file: 64 KB chunks (`pack`) under descriptors of
/// format `fmt` (0x14550DB40). Without `compress` the stored bytes are the contents themselves, padded
/// to 16.
fn file_chunks(bytes: &[u8], fmt: u8, compress: bool) -> Result<(Vec<u8>, Vec<u64>)> {
    // shortcut: every file under a format-4 table in 1.0.2.1 (56 of them) is one chunk, so how the game
    // cuts a larger one there is not known; such a file is refused, not guessed at
    ensure!(fmt == 3 || bytes.len() <= CHUNK, "a file of {} bytes under a format-{fmt} chunk table: more than one chunk is not seen in the game's archives", bytes.len());
    let (mut out, mut table) = (Vec::new(), Vec::new());
    for piece in bytes.chunks(CHUNK) {
        let (codec, data) = pack(piece, compress)?;
        push_chunk(&mut out, 0, &mut table, &data, piece.len(), codec, fmt)?;
    }
    Ok((out, table))
}

/// `bytes` (a resource whose virtual block is its first `virt` bytes) as the game's archives hold a
/// resource: 16 zero bytes, then one chunk (`pack`) per piece of each block (`block_chunks`), the
/// virtual block first, under descriptors of format `fmt` (2 or 4). Every resource of the game's
/// archives is stored so; the game's DirectStorage requests for a resource start 16 bytes into it, so
/// one stored without those bytes is read 16 bytes late. Without `compress` the contents follow the
/// 16 bytes as they are.
fn resource_chunks(
    bytes: &[u8],
    virt: usize,
    fmt: u8,
    compress: bool,
) -> Result<(Vec<u8>, Vec<u64>)> {
    ensure!(virt <= bytes.len(), "virtual block past the resource's end");
    let cap = match fmt {
        2 => 0x200_0000,
        4 => 0x80_0000,
        _ => bail!("a resource under a format-{fmt} chunk table"),
    };
    let mut sizes = Vec::new();
    block_chunks(virt, cap, &mut sizes);
    block_chunks(bytes.len() - virt, cap, &mut sizes);
    let (mut out, mut table, mut at) = (vec![0u8; LEAD], Vec::new(), 0);
    for n in sizes {
        let (codec, data) = pack(&bytes[at..at + n], compress)?;
        push_chunk(&mut out, LEAD, &mut table, &data, n, codec, fmt)?;
        at += n;
    }
    Ok((out, table))
}

/// The stored bytes `Change::raw` gives contents: the contents as they are, padded to 16, after 16
/// zero bytes for a resource (`virt` > 0: the bytes of its virtual block, which like the physical
/// block is a multiple of 16). `mod live` writes them over the entry when a file changes.
pub fn raw_stored(bytes: &[u8], virt: u64) -> Result<Vec<u8>> {
    let lead = if virt > 0 { LEAD } else { 0 };
    ensure!(
        virt == 0 || virt as usize <= bytes.len() && virt % 16 == 0 && bytes.len() % 16 == 0,
        "a resource of {} bytes with a virtual block of {virt}",
        bytes.len()
    );
    let mut b = vec![0u8; lead];
    b.extend_from_slice(bytes);
    b.resize(align(b.len(), 16), 0);
    Ok(b)
}

struct Item {
    raw: RawValues,
    /// the original entry's stored bytes (offset, length in the archive), or new stored bytes
    src: Result<(u64, u64), Vec<u8>>,
    external: Option<(PathBuf, u64)>,
    size: u64,
    ty: Option<u8>,
    align: u64,
}

/// Whether `rebuild` would write `a` with `changes`: everything it does but write the data, so its
/// refusals show without copying the archive.
pub fn check(exe: &Exe, a: &Archive, changes: Vec<Change>) -> Result<()> {
    check_entries(exe, a, changes, Vec::new(), Vec::new(), Vec::new())
}

/// Check a rebuild using stable entry indices for app-provided operations.
pub fn check_entries(
    exe: &Exe,
    a: &Archive,
    changes: Vec<Change>,
    edits: Vec<EntryEdit>,
    deletions: Vec<Deletion>,
    renames: Vec<Rename>,
) -> Result<()> {
    plan_entries(exe, a, changes, Vec::new(), edits, deletions, renames).map(|_| ())
}

/// The new TOC of `a` with `changes`, its items and where each goes.
#[cfg(test)]
fn plan(exe: &Exe, a: &Archive, changes: Vec<Change>) -> Result<(Vec<u8>, Vec<Item>, Vec<u64>)> {
    plan_entries(
        exe,
        a,
        changes,
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    )
}

fn plan_entries(
    exe: &Exe,
    a: &Archive,
    changes: Vec<Change>,
    file_changes: Vec<FileChange>,
    edits: Vec<EntryEdit>,
    deletions: Vec<Deletion>,
    renames: Vec<Rename>,
) -> Result<(Vec<u8>, Vec<Item>, Vec<u64>)> {
    let (toc, raws) = a.raw_toc(exe)?;
    let runs = array_runs(&a.header, &toc)
        .with_context(|| format!("{}: its table of contents cannot be rewritten", a.label))?;
    let has = |c: u64| a.columns.iter().any(|x| x.0 == c);
    ensure!(has(COL_NAME), "{}: no name column", a.label);

    // A change replaces the entry of its name and type: two entries of an archive may share a name hash
    // (6,705 entries share one with an earlier entry, none also its type). A change without a type (a
    // name without one of the executable's extensions) also replaces the entry of its name whose type
    // has no extension (466,359 entries have a type of 64 to 115), and that entry keeps its type.
    let extless = |e: &crate::rpf::Entry| e.ty.is_some_and(|t| exe.ext(t).is_none());
    let mut by_name: HashMap<(u64, Option<u8>), Change> =
        changes.into_iter().map(|c| ((c.name, c.ty), c)).collect();
    let mut picked: Vec<Option<Change>> = a
        .entries
        .iter()
        .map(|e| by_name.remove(&(e.name, e.ty)))
        .collect();
    for (i, e) in a.entries.iter().enumerate() {
        if picked[i].is_none() && extless(e) {
            if let Some(mut c) = by_name.remove(&(e.name, None)) {
                let twin =
                    a.entries.iter().enumerate().any(|(k, x)| {
                        k != i && x.name == e.name && picked[k].is_none() && extless(x)
                    });
                ensure!(!twin, "{}: entry {:016x}: two entries of this name have types without an extension, and which one is meant is not known", a.label, e.name);
                c.ty = e.ty;
                picked[i] = Some(c);
            }
        }
    }
    let mut items = Vec::new();
    let mut deleted = vec![false; a.entries.len()];
    for deletion in deletions {
        ensure!(
            deletion.index < deleted.len(),
            "{}: deletion entry index {} is out of range",
            a.label,
            deletion.index
        );
        ensure!(
            !deleted[deletion.index],
            "{}: entry {} is deleted more than once",
            a.label,
            deletion.index
        );
        deleted[deletion.index] = true;
    }
    let mut renamed = HashMap::new();
    for rename in renames {
        ensure!(
            rename.index < a.entries.len(),
            "{}: rename entry index {} is out of range",
            a.label,
            rename.index
        );
        ensure!(
            !deleted[rename.index],
            "{}: entry {} cannot be renamed and deleted",
            a.label,
            rename.index
        );
        ensure!(
            !a.entries[rename.index].ty.is_some_and(|ty| ty == 0),
            "{}: nested archives cannot be renamed without rebuilding their parent relationship",
            a.label
        );
        ensure!(
            renamed.insert(rename.index, rename).is_none(),
            "{}: entry {} is renamed more than once",
            a.label,
            rename.index
        );
    }
    let mut edited = HashMap::new();
    for edit in edits {
        let index = edit.index;
        ensure!(
            index < a.entries.len(),
            "{}: replacement entry index {index} is out of range",
            a.label
        );
        ensure!(
            !deleted[index],
            "{}: entry {index} cannot be replaced and deleted",
            a.label
        );
        ensure!(
            !a.entries[index].ty.is_some_and(|ty| ty == 0),
            "{}: nested archives cannot be replaced without rebuilding their parent relationship",
            a.label
        );
        ensure!(
            edited.insert(index, edit).is_none(),
            "{}: entry {index} is replaced more than once",
            a.label
        );
    }
    // how the archive stores each type: its first file form, else Resource when all are resources
    let mut typed: HashMap<Option<u8>, Form> = HashMap::new();
    for (index, ((e, mut raw), mut c)) in a.entries.iter().zip(raws).zip(picked).enumerate() {
        if deleted[index] {
            continue;
        }
        if let Some(rename) = renamed.get(&index) {
            let name = raw
                .iter_mut()
                .find(|r| r.0 == COL_NAME)
                .context("entry has no name value")?;
            name.1[..8].copy_from_slice(&rename.name.to_le_bytes());
            if let Some(hash) = raw.iter_mut().find(|r| r.0 == COL_HASH32) {
                hash.1[..4].copy_from_slice(&rename.hash32.unwrap_or(0).to_le_bytes());
            }
        }
        if let Some(edit) = edited.remove(&index) {
            let rename = renamed.get(&index);
            c = Some(Change {
                name: rename.map_or(e.name, |r| r.name),
                hash32: rename.and_then(|r| r.hash32).or(e.hash32),
                ty: e.ty,
                bytes: edit.bytes,
                raw: edit.raw,
            });
        }
        let align = (1u64 << e.offset.trailing_zeros().min(16)).max(16);
        let form = form_of(e, &raw);
        let f = typed.entry(e.ty).or_insert(form);
        if matches!(f, Form::Resource(_)) {
            *f = form;
        }
        match c {
            None => items.push(Item {
                raw,
                src: Ok((e.offset, e.stored)),
                external: None,
                size: e.size,
                ty: e.ty,
                align,
            }),
            Some(c) => items.push(
                new_item(raw, c, form, &has, align)
                    .with_context(|| format!("{}: entry {:016x}", a.label, e.name))?,
            ),
        }
    }
    let mut added: Vec<Change> = by_name.into_values().collect();
    added.sort_by_key(|c| (c.hash32.unwrap_or(0), c.name));
    let chunked = Form::Chunks(if a.entries.iter().any(|e| e.chunk_fmt == 4) {
        4
    } else {
        3
    });
    for c in added {
        let name = c.name;
        let form = match typed.get(&c.ty) {
            _ if c.ty == Some(0) || !has(COL_CHUNKS) => Form::Plain,
            // a resource needs its own kind of location, with the sizes of its blocks: not written yet
            Some(Form::Resource(_)) => {
                let ty = c.ty.map_or("untyped".into(), |t| {
                    exe.ext(t).map_or(format!("type {t}"), |x| format!(".{x}"))
                });
                bail!("{}: entry {name:016x} cannot be added: every {ty} entry in it is a resource, and adding a resource is not supported (replace one instead)", a.label)
            }
            // never a deflate stream: the archive's own chunk table format instead
            Some(Form::Deflate) | None => chunked,
            Some(f) => *f,
        };
        let mut raw: RawValues = vec![(COL_NAME, c.name.to_le_bytes().to_vec())];
        if let (true, Some(h32)) = (has(COL_HASH32), c.hash32) {
            raw.push((COL_HASH32, h32.to_le_bytes().to_vec()));
        }
        // a location record of the archive's own kind; its fields are filled in at layout
        let loc = if has(COL_LOC) {
            (COL_LOC, vec![0; 24])
        } else if has(COL_LOC_ALT) {
            (COL_LOC_ALT, vec![0; 16])
        } else {
            bail!(
                "{}: entry {name:016x} cannot be added: the archive has only resource locations",
                a.label
            )
        };
        raw.push(loc);
        items.push(
            new_item(raw, c, form, &has, 0x1000)
                .with_context(|| format!("{}: entry {name:016x}", a.label))?,
        );
    }
    for file in file_changes {
        ensure!(
            file.ty != Some(0),
            "{}: nested archive files cannot be added as raw file streams",
            a.label
        );
        let metadata = std::fs::metadata(&file.path).with_context(|| {
            format!(
                "{}: could not inspect added file {}",
                a.label,
                file.path.display()
            )
        })?;
        ensure!(
            metadata.is_file(),
            "{}: added path is not a regular file: {}",
            a.label,
            file.path.display()
        );
        let size = metadata.len();
        let form = match typed.get(&file.ty) {
            Some(Form::Resource(_)) => bail!(
                "{}: cannot add a file of this type because every existing entry is a resource",
                a.label
            ),
            Some(Form::Deflate) | None => chunked,
            Some(f) => *f,
        };
        ensure!(
            matches!(form, Form::Chunks(_)),
            "{}: file additions require a chunked file form",
            a.label
        );
        let Form::Chunks(fmt) = form else {
            unreachable!()
        };
        ensure!(fmt == 3 || size <= CHUNK as u64, "{}: a file of {size} bytes under a format-{fmt} chunk table exceeds the supported one-chunk limit", a.label);
        let mut table = Vec::new();
        let mut stored = 0u64;
        let mut remaining = size;
        while remaining > 0 {
            let part = remaining.min(CHUNK as u64);
            ensure!(
                table.len() < u16::MAX as usize,
                "{}: added file {} exceeds the supported chunk count",
                a.label,
                file.path.display()
            );
            let pad = (16 - part % 16) % 16;
            table.push(chunk_word(
                &Chunk {
                    stored: part as u32,
                    pad: pad as u32,
                    size: part as u32,
                    codec: 0,
                },
                fmt,
                stored,
            )?);
            stored = stored
                .checked_add(part + pad)
                .context("added file storage size overflow")?;
            remaining -= part;
        }
        let mut raw = vec![(COL_NAME, file.name.to_le_bytes().to_vec())];
        if has(COL_HASH32) {
            if let Some(hash) = file.hash32 {
                raw.push((COL_HASH32, hash.to_le_bytes().to_vec()));
            }
        }
        let location = if has(COL_LOC) {
            (COL_LOC, vec![0; 24])
        } else if has(COL_LOC_ALT) {
            (COL_LOC_ALT, vec![0; 16])
        } else {
            bail!(
                "{}: archive has only resource locations; cannot add file",
                a.label
            )
        };
        raw.push(location);
        let mut chunk_value = vec![0u8; 8];
        chunk_value[4..6].copy_from_slice(&(table.len() as u16).to_le_bytes());
        chunk_value[6] = 8;
        chunk_value[7] = fmt;
        for descriptor in table {
            chunk_value.extend_from_slice(&descriptor.to_le_bytes());
        }
        raw.push((COL_CHUNKS, chunk_value));
        items.push(Item {
            raw,
            src: Err(Vec::new()),
            external: Some((file.path, size)),
            size,
            ty: file.ty,
            align: 0x1000,
        });
        typed.insert(file.ty, form);
    }
    ensure!(
        edited.is_empty(),
        "{}: replacement operation could not be matched",
        a.label
    );
    let (toc_bytes, offsets) = lay_out(&toc, &a.header, &items, &runs)?;
    Ok((toc_bytes, items, offsets))
}

/// Header and TOC for `items`, and where each goes: right after the TOC, each at its alignment.
fn lay_out(
    toc: &[u8],
    h: &Header,
    items: &[Item],
    runs: &[(u64, usize, usize)],
) -> Result<(Vec<u8>, Vec<u64>)> {
    let (ncol, ntr) = (h.columns() as usize, h.trailer_columns() as usize);
    let desc0 = align(
        0x40 + align(h.chunk_dir_len() as usize * 8, 16) + h.chunk_data_len() as usize,
        16,
    );
    // column descriptors as they are: hash, rows, offset, stride, flag u16, u32
    let cols: Vec<(u64, u16, u16, u32)> = (0..ncol)
        .map(|j| {
            let o = desc0 + j * 24;
            (
                rd64(toc, o),
                rd16(toc, o + 16),
                rd16(toc, o + 18),
                rd32(toc, o + 20),
            )
        })
        .collect();
    // the TOC's size does not depend on the offsets: lay it out once with zeros, then for real
    let probe = serialize(
        toc,
        h,
        &cols,
        ncol - ntr,
        items,
        &vec![0; items.len()],
        runs,
    )?;
    let mut at = align(probe.len(), 16) as u64;
    let mut offsets = vec![0u64; items.len()];
    let mut order: Vec<usize> = (0..items.len()).collect();
    order.sort_by_key(|&i| match &items[i].src {
        Ok((o, _)) => (0, *o),
        Err(_) => (1, i as u64),
    });
    for i in order {
        let n = stored_len(&items[i]);
        at = at.div_ceil(items[i].align) * items[i].align;
        // In the game's archives an entry is 4 KiB aligned (1,183,634 of 1,255,039) or lies wholly
        // inside one 4 KiB page (the other 71,405).
        if at % 0x1000 + n > 0x1000 {
            at = at.div_ceil(0x1000) * 0x1000;
        }
        offsets[i] = at;
        at += n;
    }
    Ok((
        serialize(toc, h, &cols, ncol - ntr, items, &offsets, runs)?,
        offsets,
    ))
}

/// Writes `a` with `changes` applied to `out`.
pub fn rebuild(exe: &Exe, a: &Archive, changes: Vec<Change>, out: &mut dyn Write) -> Result<()> {
    rebuild_entries(exe, a, changes, Vec::new(), Vec::new(), Vec::new(), out)
}

/// Rebuild an archive using stable entry indices for replacements, deletions and renames.
pub fn rebuild_entries(
    exe: &Exe,
    a: &Archive,
    changes: Vec<Change>,
    edits: Vec<EntryEdit>,
    deletions: Vec<Deletion>,
    renames: Vec<Rename>,
    out: &mut dyn Write,
) -> Result<()> {
    rebuild_entries_with_files(exe, a, changes, Vec::new(), edits, deletions, renames, out)
}

/// Rebuild an archive and stream added files from disk rather than buffering their bytes.
pub fn rebuild_entries_with_files(
    exe: &Exe,
    a: &Archive,
    changes: Vec<Change>,
    file_changes: Vec<FileChange>,
    edits: Vec<EntryEdit>,
    deletions: Vec<Deletion>,
    renames: Vec<Rename>,
    out: &mut dyn Write,
) -> Result<()> {
    let (toc_bytes, items, offsets) =
        plan_entries(exe, a, changes, file_changes, edits, deletions, renames)?;
    out.write_all(&toc_bytes)?;
    let mut pos = toc_bytes.len() as u64;
    let mut src = std::fs::File::open(&a.path)?;
    let mut order: Vec<usize> = (0..items.len()).collect();
    order.sort_by_key(|&i| offsets[i]);
    for i in order {
        ensure!(
            offsets[i] >= pos,
            "layout error: entry at 0x{:X} before 0x{pos:X}",
            offsets[i]
        );
        write_zeros(out, offsets[i] - pos)?;
        if let Some((path, size)) = &items[i].external {
            let mut input = File::open(path)
                .with_context(|| format!("could not open added file {}", path.display()))?;
            let mut remaining = *size;
            let mut buffer = vec![0u8; CHUNK];
            while remaining > 0 {
                let part = remaining.min(CHUNK as u64) as usize;
                input
                    .read_exact(&mut buffer[..part])
                    .with_context(|| format!("short read from added file {}", path.display()))?;
                out.write_all(&buffer[..part])?;
                let pad = (16 - part % 16) % 16;
                if pad > 0 {
                    out.write_all(&[0u8; 16][..pad])?;
                }
                remaining -= part as u64;
            }
        } else {
            match &items[i].src {
                Ok((off, len)) => {
                    src.seek(SeekFrom::Start(a.base + off))?;
                    let n = std::io::copy(&mut (&mut src).take(*len), out)?;
                    ensure!(n == *len, "{}: short read", a.label);
                }
                Err(bytes) => out.write_all(bytes)?,
            }
        }
        pos = offsets[i] + stored_len(&items[i]);
    }
    Ok(())
}

fn write_zeros(out: &mut dyn Write, mut size: u64) -> Result<()> {
    const ZEROES: [u8; 64 * 1024] = [0; 64 * 1024];
    while size > 0 {
        let count = size.min(ZEROES.len() as u64) as usize;
        out.write_all(&ZEROES[..count])?;
        size -= count as u64;
    }
    Ok(())
}

fn stored_len(it: &Item) -> u64 {
    if let Some((_, size)) = &it.external {
        return size + if size % 16 == 0 { 0 } else { 16 - size % 16 };
    }
    match &it.src {
        Ok((_, n)) => *n,
        Err(b) => b.len() as u64,
    }
}

/// An entry with new contents, stored in `form` (the form of the entry they replace): its values with
/// the cipher and the trailer digest dropped and the chunk table replaced. `Change::raw` asks for no
/// compression: every chunk stored as it is.
fn new_item(
    mut raw: RawValues,
    c: Change,
    form: Form,
    has: &dyn Fn(u64) -> bool,
    alignment: u64,
) -> Result<Item> {
    let size = c.bytes.len() as u64;
    // the cipher (new contents are not encrypted), the chunk table (written below) and the digest (of
    // the old contents) go; every other column stays, e.g. 0x90456C0FBC4D5746, which the game reads at
    // 0x141DEF294 and files the entry under
    raw.retain(|(col, _)| !matches!(*col, COL_CIPHER | COL_CHUNKS | COL_DIGEST));
    let mut table = None;
    let stored = match form {
        Form::Resource(fmt) => {
            // u32[0] & 0x7FFFFFF0 = virtual block bytes, u32[1] & ~0xF = physical block bytes. Bit 31
            // and the low bits take one value per resource type (36 types, 1,153,560 resources; u32[1]
            // & 0xF eight values) and stay, as the type does. The file does not say where the virtual
            // block ends, so a resource with a physical block takes contents of its old length only;
            // one without (text tables) takes any length as its virtual block.
            let r = raw
                .iter_mut()
                .find(|r| r.0 == COL_LOC_RSC)
                .context("a resource without a resource location")?;
            let (w0, phys) = (rd32(&r.1, 0), (rd32(&r.1, 4) & 0xFFFF_FFF0) as u64);
            let old = (w0 & 0x7FFF_FFF0) as u64 + phys;
            ensure!(phys == 0 || size == old, "a resource with a physical block takes contents of its old length ({old} bytes), not {size}: where its virtual block would end is not known");
            let virt = size - phys;
            ensure!(virt % 16 == 0 && virt > 0 && virt <= 0x7FFF_FFF0, "a resource's virtual block is a multiple of 16 bytes, from 16 to 0x7FFFFFF0, not {virt}");
            r.1[..4].copy_from_slice(&((w0 & 0x8000_000F) | virt as u32).to_le_bytes());
            ensure!(
                has(COL_CHUNKS),
                "a resource in an archive without a chunk column"
            );
            let (data, t) = resource_chunks(&c.bytes, virt as usize, fmt, !c.raw)?;
            table = Some((t, fmt));
            data
        }
        Form::Chunks(fmt) if has(COL_CHUNKS) => {
            let (data, t) = file_chunks(&c.bytes, fmt, !c.raw)?;
            table = Some((t, fmt));
            data
        }
        Form::Deflate => {
            ensure!(
                !c.raw,
                "an entry stored as a deflate stream cannot be stored uncompressed"
            );
            let mut z = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
            z.write_all(&c.bytes)?;
            let mut z = z.finish()?;
            // the game goes by the location's deflate flag, kept from the entry replaced; vicerpf's
            // reader by the size exceeding the stored bytes (rpf.rs)
            ensure!(
                align(z.len(), 16) < c.bytes.len(),
                "contents that deflate does not shrink cannot replace a deflate-stored entry"
            );
            z.resize(align(z.len(), 16), 0);
            z
        }
        Form::Plain | Form::Chunks(_) => {
            let mut b = c.bytes;
            b.resize(align(b.len(), 16), 0);
            b
        }
    };
    if let Some((t, fmt)) = table {
        let mut v = vec![0u8; 8];
        v[4..6].copy_from_slice(&(t.len() as u16).to_le_bytes());
        v[6] = 8; // as in every 1.0.2.1 archive
        v[7] = fmt;
        for d in t {
            v.extend_from_slice(&d.to_le_bytes());
        }
        raw.push((COL_CHUNKS, v));
    }
    Ok(Item {
        raw,
        src: Err(stored),
        external: None,
        size,
        ty: c.ty,
        align: alignment,
    })
}

/// The rows of columns `js`, whose values start at `base` in the TOC, then their out-of-line data in
/// column order (as the game's archives have it): each chunk value's table, and each array column's
/// run of arrays copied from the old TOC `toc` (`runs`) to an address of the same alignment mod 16, the
/// rows' offsets rewritten. Element sizes are not needed.
fn section(
    toc: &[u8],
    cols: &[(u64, u16, u16, u32)],
    rows: &[Vec<Vec<u8>>],
    js: std::ops::Range<usize>,
    base: usize,
    runs: &[(u64, usize, usize)],
    offs: &mut [u32],
) -> Result<Vec<u8>> {
    let mut vals = Vec::new();
    let mut at = vec![Vec::new(); cols.len()]; // where each row went
    for j in js.clone() {
        vals.resize(align(vals.len(), 8), 0);
        offs[j] = vals.len() as u32;
        for r in &rows[j] {
            at[j].push(vals.len());
            vals.extend_from_slice(&r[..cols[j].1 as usize]);
        }
    }
    for j in js {
        if cols[j].0 == COL_CHUNKS {
            for (r, &a) in rows[j].iter().zip(&at[j]) {
                vals.resize(align(vals.len(), 8), 0);
                let rel = (vals.len() - a) as u32;
                vals[a..a + 4].copy_from_slice(&rel.to_le_bytes());
                vals.extend_from_slice(&r[cols[j].1 as usize..]);
            }
        } else if let Some(&(_, start, end)) = runs.iter().find(|r| r.0 == cols[j].0) {
            vals.resize(vals.len() + (start + 16 - (base + vals.len()) % 16) % 16, 0);
            let new = vals.len();
            vals.extend_from_slice(&toc[start..end]);
            // a row holds where its array starts in the old TOC (Archive::raw_toc)
            for (r, &a) in rows[j].iter().zip(&at[j]) {
                let t = (rd32(r, 0) as usize)
                    .checked_sub(start)
                    .filter(|&t| t <= end - start)
                    .context("an array outside its run")?;
                vals[a..a + 4].copy_from_slice(&((new + t - a) as u32).to_le_bytes());
            }
        }
    }
    Ok(vals)
}

/// Header and TOC for `items` at `offsets`, laid out as 0x14087AFF0 reads it.
fn serialize(
    toc: &[u8],
    h: &Header,
    cols: &[(u64, u16, u16, u32)],
    nmain: usize,
    items: &[Item],
    offsets: &[u64],
    runs: &[(u64, usize, usize)],
) -> Result<Vec<u8>> {
    let ncol = cols.len();
    let count = items.len();
    // chunks of section B, all but 1 (the key of an encrypted TOC)
    let n0 = h.chunk_dir_len() as usize;
    let b0 = 0x40 + align(n0 * 8, 16);
    let dir: Vec<(u16, usize)> = (0..n0)
        .map(|i| {
            (
                rd16(toc, 0x40 + i * 8),
                rd32(toc, 0x40 + i * 8 + 4) as usize,
            )
        })
        .collect();
    let mut kept: Vec<(u16, Vec<u8>)> = Vec::new();
    for &(id, off) in &dir {
        let end = dir
            .iter()
            .map(|d| d.1)
            .filter(|&o| o > off)
            .min()
            .unwrap_or(h.chunk_data_len() as usize);
        if id != 1 {
            kept.push((id, toc[b0 + off..b0 + end].to_vec()));
        }
    }
    // chunk 9 lists the types of the archive's entries (0xFF: none): { u8 count, u8 types[count] }
    if let Some(c9) = kept.iter_mut().find(|c| c.0 == 9) {
        let mut types: Vec<u8> = items.iter().map(|it| it.ty.unwrap_or(0xFF)).collect();
        types.sort_unstable();
        types.dedup();
        let mut v = vec![types.len() as u8];
        v.extend(&types);
        v.resize(c9.1.len().max(align(v.len(), 8)), 0);
        c9.1 = v;
    }
    let mut b = Vec::new();
    let mut a_dir = Vec::new();
    for (id, data) in &kept {
        a_dir.extend_from_slice(&id.to_le_bytes());
        a_dir.extend_from_slice(&[0, 0]);
        a_dir.extend_from_slice(&(b.len() as u32).to_le_bytes());
        b.extend_from_slice(data);
        b.resize(align(b.len(), 8), 0);
    }
    b.resize(align(b.len(), 16), 0);

    // column values per item, with locations filled in
    let mut values: Vec<Vec<Option<Vec<u8>>>> = vec![vec![None; count]; ncol];
    for (i, it) in items.iter().enumerate() {
        for (col, v) in &it.raw {
            let Some(j) = cols.iter().position(|c| c.0 == *col) else {
                continue;
            };
            let mut v = v.clone();
            let (off, stored, size, ty) =
                (offsets[i], stored_len(it), it.size, it.ty.unwrap_or(0xFF));
            match *col {
                COL_LOC => {
                    let w0 = (rd64(&v, 0) & !0xFF_FFFF_FFFF & !(0xFF << 40))
                        | (off >> 4)
                        | (ty as u64) << 40;
                    let w1 = (rd64(&v, 8) & !0xFF_FFFF_FFFF) | (stored >> 4);
                    let w2 = (rd64(&v, 16) & !0xFFF_FFFF_FFFF) | size;
                    v[..8].copy_from_slice(&w0.to_le_bytes());
                    v[8..16].copy_from_slice(&w1.to_le_bytes());
                    v[16..24].copy_from_slice(&w2.to_le_bytes());
                }
                COL_LOC_ALT => {
                    v[..4].copy_from_slice(&((stored >> 4) as u32).to_le_bytes());
                    v[4..8].copy_from_slice(&((off >> 4) as u32).to_le_bytes());
                    let w = (rd64(&v, 8) & !0xFFFF_FFFF_FFFF & !(0xFF << 48))
                        | size
                        | (ty as u64) << 48;
                    v[8..16].copy_from_slice(&w.to_le_bytes());
                }
                COL_LOC_RSC => {
                    v[8..12].copy_from_slice(&((stored >> 4) as u32).to_le_bytes());
                    v[12..16].copy_from_slice(&((off >> 4) as u32).to_le_bytes());
                }
                _ => {}
            }
            ensure!(
                off >> 4 < 1 << 40 && stored >> 4 < 1 << 40,
                "entry past the location's range"
            );
            values[j][i] = Some(v);
        }
    }
    // dictionaries: equal values share a row; chunk values (each points at its own table) and locations
    // (so the layout does not depend on the offsets) never do
    let mut rows: Vec<Vec<Vec<u8>>> = vec![Vec::new(); ncol];
    let mut index: Vec<Vec<Option<usize>>> = vec![vec![None; count]; ncol];
    for j in 0..ncol {
        let stride = cols[j].1 as usize;
        let mut seen: HashMap<Vec<u8>, usize> = HashMap::new();
        for i in 0..count {
            if let Some(v) = &values[j][i] {
                let key = v[..stride].to_vec();
                let unique = matches!(cols[j].0, COL_CHUNKS | COL_LOC | COL_LOC_ALT | COL_LOC_RSC);
                let r = if unique {
                    None
                } else {
                    seen.get(&key).copied()
                };
                let r = r.unwrap_or_else(|| {
                    rows[j].push(v.clone());
                    seen.insert(key, rows[j].len() - 1);
                    rows[j].len() - 1
                });
                index[j][i] = Some(r);
            }
        }
    }
    let max_rows = rows.iter().map(Vec::len).max().unwrap_or(0);
    let w: usize = if max_rows < 0xFF {
        1
    } else if max_rows < 0xFFFF {
        2
    } else {
        4
    };
    let null = if w == 4 {
        u32::MAX as usize
    } else {
        (1 << (8 * w)) - 1
    };

    let desc = align(0x40 + a_dir.len().div_ceil(16) * 16 + b.len(), 16);
    let idx = align(desc + ncol * 24, w);
    let data = align(idx + nmain * count * w, 8);
    let mut offs = vec![0u32; ncol];
    let vals = section(toc, cols, &rows, 0..nmain, data, runs, &mut offs)?;
    let end = align(data + vals.len(), 16);
    let tidx = align(end, w);
    let tdata = align(tidx + (ncol - nmain) * count * w, 8);
    let tvals = section(toc, cols, &rows, nmain..ncol, tdata, runs, &mut offs)?;
    let size = align(tdata + tvals.len(), 16);

    let mut t = vec![0u8; size];
    t[..0x40].copy_from_slice(&h.raw);
    t[4..8].copy_from_slice(&(size as u32).to_le_bytes());
    t[8..12].copy_from_slice(&(end as u32).to_le_bytes());
    t[0x0C..0x10].fill(0); // the block it gives the length of is not written
    t[0x1A..0x1C].copy_from_slice(&(kept.len() as u16).to_le_bytes());
    t[0x1C..0x20].copy_from_slice(&(b.len() as u32).to_le_bytes());
    t[0x24..0x28].copy_from_slice(&(count as u32).to_le_bytes());
    t[0x2C] = w as u8;
    t[0x2E] = 0; // TOC in the clear
    t[0x40..0x40 + a_dir.len()].copy_from_slice(&a_dir);
    let bstart = 0x40 + a_dir.len().div_ceil(16) * 16;
    t[bstart..bstart + b.len()].copy_from_slice(&b);
    for (j, c) in cols.iter().enumerate() {
        let o = desc + j * 24;
        t[o..o + 8].copy_from_slice(&c.0.to_le_bytes());
        t[o + 8..o + 12].copy_from_slice(&(rows[j].len() as u32).to_le_bytes());
        t[o + 12..o + 16].copy_from_slice(&offs[j].to_le_bytes());
        t[o + 16..o + 18].copy_from_slice(&c.1.to_le_bytes());
        t[o + 18..o + 20].copy_from_slice(&c.2.to_le_bytes());
        t[o + 20..o + 24].copy_from_slice(&c.3.to_le_bytes());
    }
    let put = |t: &mut [u8], at: usize, v: usize| match w {
        1 => t[at] = v as u8,
        2 => t[at..at + 2].copy_from_slice(&(v as u16).to_le_bytes()),
        _ => t[at..at + 4].copy_from_slice(&(v as u32).to_le_bytes()),
    };
    for i in 0..count {
        for j in 0..ncol {
            let (base, nc, jj) = if j < nmain {
                (idx, nmain, j)
            } else {
                (tidx, ncol - nmain, j - nmain)
            };
            put(
                &mut t,
                base + (i * nc + jj) * w,
                index[j][i].unwrap_or(null),
            );
        }
    }
    t[data..data + vals.len()].copy_from_slice(&vals);
    t[tdata..tdata + tvals.len()].copy_from_slice(&tvals);
    Ok(t)
}

/// What `name` (as shown: with its type's extension, or a full name) is in `a`: its hash, type and joaat.
pub fn naming(exe: &Exe, name: &str) -> (u64, Option<u8>, Option<u32>) {
    let lower = name.to_ascii_lowercase().replace('\\', "/");
    if let Some((stem, ext)) = lower.rsplit_once('.') {
        if let Some(ty) = (0..=255u8).find(|&t| exe.ext(t) == Some(ext)) {
            return (
                crate::hash::name64(stem),
                Some(ty),
                Some(crate::hash::joaat(stem)),
            );
        }
    }
    (
        crate::hash::name64(&lower),
        None,
        Some(crate::hash::joaat(&lower)),
    )
}

/// Opens the archive `out` was written to, to check what was written.
#[cfg(not(target_arch = "wasm32"))]
pub fn read_back(exe: &Exe, path: &std::path::Path) -> Result<Archive> {
    Archive::open(exe, path).context("reading back the archive written")
}

/// A plaintext archive file with columns `cols` (hash, stride; sorted) and no entries: a start for
/// `rebuild` (tests).
#[doc(hidden)]
pub fn empty_archive(path: &std::path::Path, cols: &[(u64, u16)]) {
    let size = align(0x40 + cols.len() * 24, 16);
    let mut b = vec![0u8; size];
    b[..4].copy_from_slice(b"9FPR");
    b[4..8].copy_from_slice(&(size as u32).to_le_bytes());
    b[8..12].copy_from_slice(&(size as u32).to_le_bytes());
    b[0x18..0x1A].copy_from_slice(&0x7A00u16.to_le_bytes());
    b[0x20..0x22].copy_from_slice(&(cols.len() as u16).to_le_bytes());
    b[0x2C] = 1;
    b[0x2D] = 0x0F;
    for (j, (h, stride)) in cols.iter().enumerate() {
        b[0x40 + j * 24..0x48 + j * 24].copy_from_slice(&h.to_le_bytes());
        b[0x50 + j * 24..0x52 + j * 24].copy_from_slice(&stride.to_le_bytes());
    }
    std::fs::write(path, b).unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpf::{
        chunk_desc, parse_toc, ARRAY_COLUMNS, COL_CHUNKS, COL_HASH32, COL_LOC, COL_NAME,
    };

    /// The chunk table of an item: (count, the byte 8, format) and its chunks.
    fn table_of(it: &Item) -> ((usize, u8, u8), Vec<Chunk>) {
        let t = &it
            .raw
            .iter()
            .find(|r| r.0 == COL_CHUNKS)
            .expect("a chunk table")
            .1;
        let n = rd16(t, 4) as usize;
        (
            (n, t[6], t[7]),
            (0..n)
                .map(|k| chunk_desc(rd64(t, 8 + 8 * k), t[7]).unwrap())
                .collect(),
        )
    }

    /// The contents an item's stored bytes hold, read as the game's archives are read.
    fn unpack(stored: &[u8], lead: usize, chunks: &[Chunk]) -> Vec<u8> {
        let (mut at, mut out) = (lead, Vec::new());
        for c in chunks {
            let piece = &stored[at..at + c.stored as usize];
            match c.codec {
                3 => {
                    flate2::read::ZlibDecoder::new(piece)
                        .read_to_end(&mut out)
                        .unwrap();
                }
                _ => out.extend_from_slice(piece),
            }
            at += (c.stored + c.pad) as usize;
        }
        assert_eq!(at, stored.len(), "the chunks end the stored bytes");
        out
    }

    /// A resource comes out as the game's archives hold one: 16 zero bytes, a chunk per piece of each
    /// block (zlib where smaller, else stored) under format-2 descriptors, and its virtual size in its
    /// location.
    #[test]
    fn resources_are_stored_as_the_game_stores_them() {
        let cut = |n, cap| {
            let mut v = Vec::new();
            block_chunks(n, cap, &mut v);
            v
        };
        assert_eq!(cut(266_240, 0x200_0000), [262_144, 4096]);
        assert_eq!(cut(2656, 0x200_0000), [2656]);
        assert_eq!(cut(3_866_624, 0x200_0000), [3_866_624]);
        assert_eq!(cut(35_090_432, 0x200_0000), [33_554_432, 1_507_328, 28_672]);
        assert_eq!(cut(9_895_936, 0x200_0000), [9_895_936]);
        assert_eq!(cut(9_895_936, 0x80_0000), [8_388_608, 1_507_328]); // under a format-4 table
        assert_eq!(cut(0, 0x200_0000), [0usize; 0]);

        let (virt, phys) = (0x1230usize, 0x2_0040usize);
        let bytes: Vec<u8> = (0..(virt + phys) as u32)
            .map(|i| (i * 7 % 251) as u8)
            .collect();
        let mut loc = vec![0u8; 24];
        loc[..4].copy_from_slice(&(0x8000_0003 | virt as u32).to_le_bytes()); // with flag bits
        loc[4..8].copy_from_slice(&(phys as u32 | 3).to_le_bytes());
        for (raw, fmt) in [(false, 2), (true, 2), (false, 4)] {
            let c = Change {
                name: 1,
                hash32: None,
                ty: Some(5),
                bytes: bytes.clone(),
                raw,
            };
            let it = new_item(
                vec![(COL_NAME, vec![1; 8]), (COL_LOC_RSC, loc.clone())],
                c,
                Form::Resource(fmt),
                &|c| c == COL_CHUNKS,
                16,
            )
            .unwrap();
            let Err(stored) = &it.src else {
                panic!("new contents")
            };
            let (head, chunks) = table_of(&it);
            assert_eq!(head, (3, 8, fmt));
            // zlib where it is smaller (the 64 bytes at the end are not), under the game's zlib header
            let codecs = if raw { [0, 0, 0] } else { [3, 3, 0] };
            assert_eq!(
                chunks
                    .iter()
                    .map(|c| (c.size as usize, c.codec))
                    .collect::<Vec<_>>(),
                [(virt, codecs[0]), (0x2_0000, codecs[1]), (0x40, codecs[2])]
            );
            assert!(
                stored[..16].iter().all(|&b| b == 0) && (raw || stored[16..18] == [0x78, 0xDA])
            );
            assert_eq!(unpack(stored, 16, &chunks), bytes);
            assert_eq!(
                rd32(&it.raw.iter().find(|r| r.0 == COL_LOC_RSC).unwrap().1, 0),
                0x8000_0003 | virt as u32
            );
            if raw {
                // the contents themselves follow the 16 bytes: what `mod live` writes over
                assert_eq!(
                    (&stored[16..], &raw_stored(&bytes, virt as u64).unwrap()),
                    (&bytes[..], stored)
                );
            }
        }
        // with a physical block, contents of another length are refused: where the virtual block would
        // end is not known
        for n in [phys, virt + phys + 16, virt + phys - 16] {
            let c = Change {
                name: 1,
                hash32: None,
                ty: Some(5),
                bytes: vec![0; n],
                raw: false,
            };
            let err = new_item(
                vec![(COL_LOC_RSC, loc.clone())],
                c,
                Form::Resource(2),
                &|c| c == COL_CHUNKS,
                16,
            )
            .err()
            .unwrap();
            assert!(format!("{err}").contains("old length"), "{err}");
        }
        // without one (a text table), any length is its virtual block
        let mut text = vec![0u8; 24];
        text[..4].copy_from_slice(&0x0000_1004u32.to_le_bytes());
        let c = Change {
            name: 1,
            hash32: None,
            ty: Some(5),
            bytes: bytes.clone(),
            raw: false,
        };
        let it = new_item(
            vec![(COL_LOC_RSC, text.clone())],
            c,
            Form::Resource(2),
            &|c| c == COL_CHUNKS,
            16,
        )
        .unwrap();
        assert_eq!(
            rd32(&it.raw.iter().find(|r| r.0 == COL_LOC_RSC).unwrap().1, 0),
            4 | (virt + phys) as u32
        );
        // but a multiple of 16
        let c = Change {
            name: 1,
            hash32: None,
            ty: Some(5),
            bytes: vec![0; 0x1238],
            raw: false,
        };
        let err = new_item(
            vec![(COL_LOC_RSC, text)],
            c,
            Form::Resource(2),
            &|c| c == COL_CHUNKS,
            16,
        )
        .err()
        .unwrap();
        assert!(format!("{err}").contains("multiple of 16"), "{err}");
    }

    /// Format-2 and format-4 descriptors as the game's archives have them (data.rpf and levels.rpf
    /// listings) decode, and are written back, bit for bit.
    #[test]
    fn game_descriptors_of_formats_2_and_4() {
        for (d, fmt, c) in [
            (
                0xF400_000F_0000_0038,
                2,
                Chunk {
                    stored: 227,
                    pad: 13,
                    size: 896,
                    codec: 3,
                },
            ),
            (
                0xCC00_02C4_0000_3000,
                2,
                Chunk {
                    stored: 11_325,
                    pad: 3,
                    size: 196_608,
                    codec: 3,
                },
            ),
            (
                0x0370_04AA_7013_0000,
                4,
                Chunk {
                    stored: 305_769,
                    pad: 7,
                    size: 1_245_184,
                    codec: 3,
                },
            ),
            (
                0x0000_0001_F000_01F0,
                4,
                Chunk {
                    stored: 496,
                    pad: 0,
                    size: 496,
                    codec: 0,
                },
            ),
        ] {
            assert_eq!(chunk_desc(d, fmt).unwrap(), c);
            assert_eq!(chunk_word(&c, fmt, 0x5550).unwrap(), d, "{d:016X}");
        }
    }

    /// A replaced entry keeps every column but the cipher, the chunk table (written anew) and the
    /// digest.
    #[test]
    fn replaced_entries_keep_their_other_columns() {
        let raw: RawValues = vec![
            (COL_CIPHER, vec![1; 64]),
            (COL_LOC, vec![0; 24]),
            (COL_NAME, vec![2; 8]),
            (TAG, vec![3; 8]),
            (ARRAY_COLUMNS[3], vec![4; 8]),
            (COL_CHUNKS, vec![5; 16]),
            (COL_DIGEST, vec![6; 8]),
        ];
        let c = Change {
            name: 1,
            hash32: None,
            ty: None,
            bytes: b"new".to_vec(),
            raw: false,
        };
        let it = new_item(raw.clone(), c, Form::Chunks(3), &|c| c == COL_CHUNKS, 16).unwrap();
        let kept: Vec<_> = it
            .raw
            .iter()
            .filter(|r| r.0 != COL_CHUNKS)
            .cloned()
            .collect();
        assert_eq!(kept, raw[1..5].to_vec());
        assert_eq!(table_of(&it).0, (1, 8, 3));
    }

    /// New contents take the form of the entry they replace.
    #[test]
    fn files_keep_their_form() {
        let bytes: Vec<u8> = (0..150_000u32).map(|i| (i / 3 % 251) as u8).collect();
        let item = |form, raw| {
            new_item(
                vec![(COL_NAME, vec![1; 8]), (COL_LOC, vec![0; 24])],
                Change {
                    name: 1,
                    hash32: None,
                    ty: None,
                    bytes: bytes.clone(),
                    raw,
                },
                form,
                &|c| c == COL_CHUNKS,
                16,
            )
            .unwrap()
        };
        // an ordinary file: 64 KB chunks under format 3, zlib where that is smaller
        let it = item(Form::Chunks(3), false);
        let Err(stored) = &it.src else { panic!() };
        let (head, chunks) = table_of(&it);
        assert_eq!(
            (head, chunks.iter().map(|c| c.size).collect::<Vec<_>>()),
            ((3, 8, 3), vec![0x10000, 0x10000, 150_000 - 0x20000])
        );
        assert_eq!(unpack(stored, 0, &chunks), bytes);
        // each descriptor says where its chunk starts, in units of 16 from bit 32
        let t = &it.raw.iter().find(|r| r.0 == COL_CHUNKS).unwrap().1;
        let starts: Vec<u64> = chunks
            .iter()
            .scan(0, |at, c| {
                let s = *at;
                *at += (c.stored + c.pad) as u64;
                Some(s)
            })
            .collect();
        assert_eq!(
            (0..3)
                .map(|k| (rd64(t, 8 + 8 * k) >> 32 & 0xFFF_FFFF) << 4)
                .collect::<Vec<_>>(),
            starts
        );
        // uncompressed: stored chunks, the contents themselves
        let it = item(Form::Chunks(3), true);
        let Err(stored) = &it.src else { panic!() };
        assert!(table_of(&it).1.iter().all(|c| c.codec == 0));
        assert_eq!(
            (&stored[..150_000], &raw_stored(&bytes, 0).unwrap()),
            (&bytes[..], stored)
        );
        // under a format-4 table a file is one chunk; a larger one is refused (not seen in the game's archives)
        let small = Change {
            name: 1,
            hash32: None,
            ty: None,
            bytes: bytes[..3000].to_vec(),
            raw: false,
        };
        let it = new_item(
            vec![(COL_LOC, vec![0; 24])],
            small,
            Form::Chunks(4),
            &|c| c == COL_CHUNKS,
            16,
        )
        .unwrap();
        let Err(stored) = &it.src else { panic!() };
        let (head, chunks) = table_of(&it);
        assert_eq!(
            (head, unpack(stored, 0, &chunks)),
            ((1, 8, 4), bytes[..3000].to_vec())
        );
        let big = Change {
            name: 1,
            hash32: None,
            ty: None,
            bytes: bytes.clone(),
            raw: false,
        };
        assert!(new_item(
            vec![(COL_LOC, vec![0; 24])],
            big,
            Form::Chunks(4),
            &|c| c == COL_CHUNKS,
            16
        )
        .is_err());
        // a sound or a nested archive: no chunk table, whatever the archive's columns
        let it = item(Form::Plain, false);
        let Err(stored) = &it.src else { panic!() };
        assert!(it.raw.iter().all(|r| r.0 != COL_CHUNKS) && stored[..150_000] == bytes[..]);
        // a deflate-stored entry: one raw deflate stream, smaller than the contents
        let it = item(Form::Deflate, false);
        let Err(stored) = &it.src else { panic!() };
        let mut out = Vec::new();
        flate2::read::DeflateDecoder::new(&stored[..])
            .read_to_end(&mut out)
            .unwrap();
        assert!(
            it.raw.iter().all(|r| r.0 != COL_CHUNKS) && stored.len() < bytes.len() && out == bytes
        );
        // what `mod live` writes is padded to 16 when the length is not a multiple of it
        let odd: Vec<u8> = (0..150_001u32).map(|i| (i % 251) as u8 | 1).collect();
        let s = raw_stored(&odd, 0).unwrap();
        assert_eq!(
            (s.len(), &s[..150_001], s[150_001..].iter().all(|&b| b == 0)),
            (150_016, &odd[..], true)
        );
    }

    const TAG: u64 = 0x9045_6C0F_BC4D_5746;

    /// An item with new contents `bytes` in `form`, named `name`, with the values `raw` besides its name.
    fn item(name: u64, ty: Option<u8>, mut raw: RawValues, bytes: &[u8], form: Form) -> Item {
        raw.push((COL_NAME, name.to_le_bytes().to_vec()));
        new_item(
            raw,
            Change {
                name,
                hash32: None,
                ty,
                bytes: bytes.to_vec(),
                raw: false,
            },
            form,
            &|c| c == COL_CHUNKS,
            16,
        )
        .unwrap()
    }

    /// A location record of `kind` (24 bytes, or 20 for a resource of `virt` and `phys` bytes) of type
    /// `ty`; `deflate` sets the flag byte after the type byte.
    fn loc(kind: u64, ty: u8, virt: u32, phys: u32, deflate: bool) -> (u64, Vec<u8>) {
        let mut v = vec![0u8; if kind == COL_LOC_RSC { 20 } else { 24 }];
        if kind == COL_LOC_RSC {
            v[..4].copy_from_slice(&virt.to_le_bytes());
            v[4..8].copy_from_slice(&phys.to_le_bytes());
            v[0x10] = ty;
        } else {
            v[6] = deflate as u8;
        }
        (kind, v)
    }

    /// An archive file at `path` holding `items` under the columns `cols` (hash, stride; the main ones,
    /// then the last `ntr` trailer ones, each part sorted) and header +0x0C = 0x5870. An array value of
    /// an item gives where its array starts in `arrays`, which holds a run per column (`runs`: start
    /// and end in `arrays`).
    fn synthetic(
        path: &std::path::Path,
        cols: &[(u64, u16)],
        ntr: u8,
        mut items: Vec<Item>,
        arrays: &[u8],
        runs: &[(u64, usize, usize)],
    ) {
        empty_archive(path, cols);
        let mut toc = std::fs::read(path).unwrap();
        toc[0x22] = ntr;
        toc[0x0C] = 0x70;
        toc[0x0D] = 0x58;
        let base = toc.len();
        toc.extend_from_slice(arrays);
        for it in &mut items {
            for (c, v) in &mut it.raw {
                if ARRAY_COLUMNS.contains(c) {
                    let t = rd32(v, 0) + base as u32;
                    v[..4].copy_from_slice(&t.to_le_bytes());
                }
            }
        }
        let runs: Vec<_> = runs.iter().map(|r| (r.0, base + r.1, base + r.2)).collect();
        let h = Header {
            raw: toc[..0x40].try_into().unwrap(),
        };
        let (mut f, offs) = lay_out(&toc, &h, &items, &runs).unwrap();
        for (it, &o) in items.iter().zip(&offs) {
            let Err(b) = &it.src else {
                panic!("new contents")
            };
            f.resize(f.len().max(o as usize + b.len()), 0);
            f[o as usize..o as usize + b.len()].copy_from_slice(b);
        }
        std::fs::write(path, f).unwrap();
    }

    /// Each entry's arrays in a TOC (decrypted) as the game finds them: at the value's address plus its
    /// offset, `count & 0x1FFFFFFF` elements of `count >> 29` bytes, or where that is 0 of the size
    /// measured in the game's archives. By (entry index, column).
    fn arrays(toc: &[u8]) -> std::collections::BTreeMap<(usize, u64), Vec<u8>> {
        let h = Header {
            raw: toc[..0x40].try_into().unwrap(),
        };
        let (_, _, raws) = parse_toc(&h, toc, true).unwrap(); // array values: value address + offset
        let mut out = std::collections::BTreeMap::new();
        for (i, raw) in raws.into_iter().enumerate() {
            for (c, v) in raw.into_iter().filter(|r| ARRAY_COLUMNS.contains(&r.0)) {
                let size = match (rd32(&v, 4) >> 29, c) {
                    (0, 0x14BB_5EE5_D9F2_9CA6) => 8,
                    (0, _) => 4,
                    (s, _) => s as usize,
                };
                let (t, n) = (rd32(&v, 0) as usize, (rd32(&v, 4) & 0x1FFF_FFFF) as usize);
                out.insert(
                    (i, c),
                    toc.get(t..t + n * size)
                        .expect("an array inside the TOC")
                        .to_vec(),
                );
            }
        }
        out
    }

    /// The arrays of every entry come through a rebuild that replaces one entry and adds another, in
    /// main and trailer columns, and a replaced entry keeps its other columns.
    #[test]
    fn array_columns_are_carried_through_rebuilds() {
        let exe = Exe::empty();
        let dir = std::env::temp_dir().join(format!("vicerpf-arrays-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (p0, p1) = (dir.join("0.rpf"), dir.join("1.rpf"));
        let [a14b, _, _, a97, ad0, _] = ARRAY_COLUMNS;
        let cols = [
            (COL_LOC, 24),
            (COL_NAME, 8),
            (TAG, 8),
            (a97, 8),
            (ad0, 8),
            (COL_CHUNKS, 8),
            (a14b, 8),
            (COL_DIGEST, 8),
        ];
        // runs: u16s at 0 (shared by two entries) and bytes at 8, floats at 20 (4 mod 16), 8-byte elements at 32
        let mut arr = vec![0u8; 48];
        arr[..6].copy_from_slice(&[1, 0, 2, 0, 3, 0]);
        arr[8..12].copy_from_slice(&[7, 0, 8, 0]);
        arr[20..28].copy_from_slice(&[0, 0, 0x80, 0x3F, 0, 0, 0, 0x40]);
        arr[32..40].copy_from_slice(&[9; 8]);
        let runs = [(a97, 0, 16), (ad0, 20, 32), (a14b, 32, 48)];
        let ptr = |c: u64, t: u32, n: u32| (c, [t.to_le_bytes(), n.to_le_bytes()].concat());
        let l = || loc(COL_LOC, 0xFF, 0, 0, false);
        let items = vec![
            item(
                0x11,
                None,
                vec![
                    l(),
                    (TAG, vec![0xD4; 8]),
                    ptr(a97, 0, 0x4000_0003),
                    ptr(ad0, 20, 2),
                ],
                b"one",
                Form::Chunks(3),
            ),
            item(
                0x22,
                None,
                vec![l(), (TAG, vec![0xF7; 8]), ptr(a97, 0, 0x4000_0003)],
                b"two",
                Form::Chunks(3),
            ),
            item(
                0x33,
                None,
                vec![l(), ptr(a97, 8, 0x2000_0004), ptr(a14b, 32, 1)],
                b"three",
                Form::Chunks(3),
            ),
            item(0x44, None, vec![l()], b"four", Form::Chunks(3)),
        ];
        synthetic(&p0, &cols, 2, items, &arr, &runs);
        let a0 = Archive::open(&exe, &p0).unwrap();
        let (toc0, raws0) = a0.raw_toc(&exe).unwrap();
        let before = arrays(&toc0);
        let want = [
            ((0, a97), &arr[..6]),
            ((0, ad0), &arr[20..28]),
            ((1, a97), &arr[..6]),
            ((2, a97), &arr[8..12]),
            ((2, a14b), &arr[32..40]),
        ];
        assert_eq!(before, want.iter().map(|(k, v)| (*k, v.to_vec())).collect());
        // the float run kept its alignment mod 16, and header +0x0C is 0
        assert_eq!(
            rd32(&raws0[0].iter().find(|r| r.0 == ad0).unwrap().1, 0) % 16,
            4
        );
        assert_eq!(rd32(&toc0, 0x0C), 0);
        // refused: a target in another column's run, and bytes among the chunk tables that no table holds
        let h0 = Header {
            raw: toc0[..0x40].try_into().unwrap(),
        };
        assert!(array_runs(&h0, &toc0).is_ok());
        let find = |pat: &[u8]| toc0.windows(pat.len()).position(|w| w == pat).unwrap();
        let mut bad = toc0.clone();
        let row = find(&0x2000_0004u32.to_le_bytes()) - 4; // entry 2's row of a97
        let float = rd32(&raws0[0].iter().find(|r| r.0 == ad0).unwrap().1, 0) as usize + 4; // inside ad0's run
        bad[row..row + 4].copy_from_slice(&((float - row) as u32).to_le_bytes());
        let err = format!("{:#}", array_runs(&h0, &bad).err().unwrap());
        assert!(err.contains("outside its run"), "{err}");
        let mut bad = toc0.clone();
        let n = find(&[1, 0, 8, 3]); // a chunk row's count, byte 8 and format: its table now holds none
        bad[n] = 0;
        let err = format!("{:#}", array_runs(&h0, &bad).err().unwrap());
        assert!(err.contains("among the chunk tables"), "{err}");

        let changes = || {
            vec![
                Change {
                    name: 0x22,
                    hash32: None,
                    ty: None,
                    bytes: b"TWO!".to_vec(),
                    raw: false,
                },
                Change {
                    name: 0x55,
                    hash32: None,
                    ty: None,
                    bytes: b"five".to_vec(),
                    raw: false,
                },
            ]
        };
        check(&exe, &a0, changes()).unwrap();
        rebuild(
            &exe,
            &a0,
            changes(),
            &mut std::fs::File::create(&p1).unwrap(),
        )
        .unwrap();
        let a1 = Archive::open(&exe, &p1).unwrap();
        let (toc1, raws1) = a1.raw_toc(&exe).unwrap();
        assert_eq!(arrays(&toc1), before);
        let get = |n: u64| {
            a1.read(&exe, a1.entries.iter().find(|e| e.name == n).unwrap())
                .unwrap()
        };
        assert_eq!(
            (get(0x11), get(0x22), get(0x55)),
            (b"one".to_vec(), b"TWO!".to_vec(), b"five".to_vec())
        );
        // the replaced entry kept its tag
        let i = a1.entries.iter().position(|e| e.name == 0x22).unwrap();
        assert_eq!(
            raws1[i].iter().find(|r| r.0 == TAG).unwrap().1,
            vec![0xF7; 8]
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Out-of-line data that no known column points at is refused, by check and rebuild alike.
    #[test]
    fn unknown_out_of_line_data_is_refused() {
        let exe = Exe::empty();
        let dir = std::env::temp_dir().join(format!("vicerpf-unknown-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p0 = dir.join("0.rpf");
        let a97 = ARRAY_COLUMNS[3];
        // 8 bytes nothing points at, then the array
        let arr = [
            0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 1, 0, 2, 0, 0, 0, 0, 0,
        ];
        let ptr = (a97, [8u32.to_le_bytes(), 2u32.to_le_bytes()].concat());
        let items = vec![item(
            0x11,
            None,
            vec![loc(COL_LOC, 0xFF, 0, 0, false), ptr],
            b"one",
            Form::Chunks(3),
        )];
        synthetic(
            &p0,
            &[(COL_LOC, 24), (COL_NAME, 8), (a97, 8), (COL_CHUNKS, 8)],
            0,
            items,
            &arr,
            &[(a97, 0, 16)],
        );
        let a0 = Archive::open(&exe, &p0).unwrap();
        let e1 = format!("{:#}", check(&exe, &a0, vec![]).err().unwrap());
        let e2 = format!(
            "{:#}",
            rebuild(&exe, &a0, vec![], &mut std::io::sink())
                .err()
                .unwrap()
        );
        assert!(
            e1.contains("0.rpf") && e1.contains("no known column points at") && e1 == e2,
            "{e1} / {e2}"
        );
        // a column not known to hold no pointer, here 0xEA2E64902A50E4B8 { u32, u32 offset, u32 count }
        // whose array is the one zero u32 after the rows
        let ea = 0xEA2E_6490_2A50_E4B8;
        let p1 = dir.join("1.rpf");
        let items = vec![item(
            0x11,
            None,
            vec![
                loc(COL_LOC, 0xFF, 0, 0, false),
                (
                    ea,
                    [1u32, 0x18, 1]
                        .iter()
                        .flat_map(|x| x.to_le_bytes())
                        .collect(),
                ),
            ],
            b"one",
            Form::Chunks(3),
        )];
        synthetic(
            &p1,
            &[(COL_LOC, 24), (COL_NAME, 8), (COL_CHUNKS, 8), (ea, 12)],
            1,
            items,
            &[],
            &[],
        );
        let a1 = Archive::open(&exe, &p1).unwrap();
        let e = format!("{:#}", check(&exe, &a1, vec![]).err().unwrap());
        assert!(e.contains("1.rpf") && e.contains("EA2E64902A50E4B8"), "{e}");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Added entries take the first file form of their type (never a deflate stream; the archive's
    /// chunk form when there is none), Plain as nested archives; adding where every entry of the type
    /// is a resource is refused. A resource with a physical block is replaced only by contents of its
    /// length. Resources read back through rebuild and Archive::read. A change replaces the entry of
    /// its name and type. check says what rebuild does.
    #[test]
    fn added_entries_and_resources() {
        let exe = Exe::empty();
        let dir = std::env::temp_dir().join(format!("vicerpf-forms-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (p0, p1) = (dir.join("0.rpf"), dir.join("1.rpf"));
        let cols = [
            (COL_LOC, 24),
            (COL_NAME, 8),
            (COL_LOC_RSC, 20),
            (COL_CHUNKS, 8),
        ];
        let pixels: Vec<u8> = (0..0x2_0040u32).map(|i| (i % 13) as u8).collect();
        let items = vec![
            item(
                5,
                Some(5),
                vec![loc(COL_LOC_RSC, 5, 0x40, 0x2_0000, false)],
                &pixels,
                Form::Resource(2),
            ),
            item(
                6,
                Some(7),
                vec![loc(COL_LOC_RSC, 7, 0x40, 0, false)],
                &[7; 0x40],
                Form::Resource(2),
            ),
            item(
                7,
                Some(7),
                vec![loc(COL_LOC, 7, 0, 0, false)],
                b"file",
                Form::Chunks(3),
            ),
            item(
                9,
                Some(9),
                vec![loc(COL_LOC, 9, 0, 0, true)],
                &[9; 1000],
                Form::Deflate,
            ),
            item(
                7,
                Some(11),
                vec![loc(COL_LOC, 11, 0, 0, false)],
                b"sound",
                Form::Plain,
            ), // the name of a .7
        ];
        synthetic(&p0, &cols, 0, items, &[], &[]);
        let a = Archive::open(&exe, &p0).unwrap();
        let (_, raws) = a.raw_toc(&exe).unwrap();
        let forms: Vec<Form> = a
            .entries
            .iter()
            .zip(&raws)
            .map(|(e, r)| form_of(e, r))
            .collect();
        assert_eq!(
            forms,
            [
                Form::Resource(2),
                Form::Resource(2),
                Form::Chunks(3),
                Form::Deflate,
                Form::Plain
            ]
        );
        // the 16-byte location's deflate flag is its byte 0xF, after the type byte
        let mut alt = vec![0u8; 16];
        alt[0xE] = 1;
        assert_eq!(
            form_of(&a.entries[3], &vec![(COL_LOC_ALT, alt.clone())]),
            Form::Plain
        );
        alt[0xF] = 1;
        assert_eq!(
            form_of(&a.entries[3], &vec![(COL_LOC_ALT, alt)]),
            Form::Deflate
        );
        // the chunk table format an added entry of type `ty` gets (None: no table)
        let added = |a: &Archive, ty: u8, raw: bool| -> Result<Option<u8>> {
            let c = Change {
                name: 0x100 + ty as u64,
                hash32: None,
                ty: Some(ty),
                bytes: vec![b'x'; 100],
                raw,
            };
            let (_, items, _) = plan(&exe, a, vec![c])?;
            Ok(items
                .last()
                .unwrap()
                .raw
                .iter()
                .find(|r| r.0 == COL_CHUNKS)
                .map(|t| t.1[7]))
        };
        let err = format!("{:#}", added(&a, 5, false).err().unwrap());
        assert!(
            err.contains("0.rpf")
                && err.contains("0000000000000105")
                && err.contains("is a resource"),
            "{err}"
        );
        assert_eq!(
            (
                added(&a, 7, false).unwrap(),
                added(&a, 9, false).unwrap(),
                added(&a, 11, false).unwrap()
            ),
            (Some(3), Some(3), None)
        );
        assert_eq!(
            (
                added(&a, 0, false).unwrap(),
                added(&a, 12, false).unwrap(),
                added(&a, 12, true).unwrap()
            ),
            (None, Some(3), Some(3))
        );
        // in an archive whose tables are of format 4, an added entry of a new type gets one too; in one
        // without a chunk column, none
        let p4 = dir.join("4.rpf");
        synthetic(
            &p4,
            &cols,
            0,
            vec![item(
                7,
                Some(7),
                vec![loc(COL_LOC, 7, 0, 0, false)],
                b"file",
                Form::Chunks(4),
            )],
            &[],
            &[],
        );
        assert_eq!(
            added(&Archive::open(&exe, &p4).unwrap(), 12, false).unwrap(),
            Some(4)
        );
        let p5 = dir.join("5.rpf");
        synthetic(
            &p5,
            &[(COL_LOC, 24), (COL_NAME, 8)],
            0,
            vec![item(
                7,
                Some(7),
                vec![loc(COL_LOC, 7, 0, 0, false)],
                b"file",
                Form::Plain,
            )],
            &[],
            &[],
        );
        assert_eq!(
            added(&Archive::open(&exe, &p5).unwrap(), 12, false).unwrap(),
            None
        );

        // resources replaced: one with a physical block (same length), one without (grown); both read
        // back through rebuild and Archive::read
        let new_pixels: Vec<u8> = pixels.iter().map(|b| b ^ 0x5A).collect();
        let text: Vec<u8> = (0..0x1230u32).map(|i| (i % 7) as u8).collect();
        let changes = || {
            vec![
                Change {
                    name: 5,
                    hash32: None,
                    ty: Some(5),
                    bytes: new_pixels.clone(),
                    raw: false,
                },
                // without a type: names the one entry of its name whose type has no extension (none has
                // one under Exe::empty), which keeps its type
                Change {
                    name: 6,
                    hash32: None,
                    ty: None,
                    bytes: text.clone(),
                    raw: false,
                },
                Change {
                    name: 7,
                    hash32: None,
                    ty: Some(11),
                    bytes: b"noise".to_vec(),
                    raw: false,
                },
            ]
        };
        check(&exe, &a, changes()).unwrap();
        rebuild(
            &exe,
            &a,
            changes(),
            &mut std::fs::File::create(&p1).unwrap(),
        )
        .unwrap();
        let b = Archive::open(&exe, &p1).unwrap();
        let e5 = b.entries.iter().find(|e| e.name == 5).unwrap();
        assert_eq!(b.entries.iter().filter(|e| e.name == 6).count(), 1);
        let e6 = b.entries.iter().find(|e| e.name == 6).unwrap();
        assert_eq!(
            (b.read(&exe, e5).unwrap(), e5.virt, e5.chunks.len()),
            (new_pixels.clone(), 0x40, 2)
        );
        assert_eq!(
            (b.read(&exe, e6).unwrap(), e6.virt, e6.ty),
            (text, 0x1230, Some(7))
        );
        // two entries of the name have types without an extension: which one is meant is not known
        let both = vec![Change {
            name: 7,
            hash32: None,
            ty: None,
            bytes: b"which".to_vec(),
            raw: false,
        }];
        let err = format!("{:#}", check(&exe, &a, both).err().unwrap());
        assert!(
            err.contains("0.rpf: entry 0000000000000007") && err.contains("which one is meant"),
            "{err}"
        );
        // of two entries with one name, the one of the change's type is replaced
        let named7: Vec<Vec<u8>> = b
            .entries
            .iter()
            .filter(|e| e.name == 7)
            .map(|e| b.read(&exe, e).unwrap())
            .collect();
        assert_eq!(named7, [b"file".to_vec(), b"noise".to_vec()]);
        assert_eq!(
            e5.stored
                - e5.chunks
                    .iter()
                    .map(|c| (c.stored + c.pad) as u64)
                    .sum::<u64>(),
            16
        );
        // another length for the one with a physical block: check and rebuild refuse it alike
        let longer = vec![Change {
            name: 5,
            hash32: None,
            ty: Some(5),
            bytes: vec![0; pixels.len() + 16],
            raw: false,
        }];
        let e1 = format!("{:#}", check(&exe, &a, longer).err().unwrap());
        let longer = vec![Change {
            name: 5,
            hash32: None,
            ty: Some(5),
            bytes: vec![0; pixels.len() + 16],
            raw: false,
        }];
        let e2 = format!(
            "{:#}",
            rebuild(&exe, &a, longer, &mut std::io::sink())
                .err()
                .unwrap()
        );
        assert!(
            e1 == e2 && e1.contains("0.rpf: entry 0000000000000005") && e1.contains("old length"),
            "{e1} / {e2}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn stable_entry_edits_deletions_and_renames_round_trip() {
        let exe = Exe::empty();
        let dir = std::env::temp_dir().join(format!("vicerpf-entry-ops-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (source, output) = (dir.join("source.rpf"), dir.join("output.rpf"));
        let columns = [
            (COL_LOC, 24),
            (COL_NAME, 8),
            (COL_HASH32, 4),
            (COL_CHUNKS, 8),
        ];
        let items = vec![
            item(
                0x11,
                Some(11),
                vec![
                    loc(COL_LOC, 11, 0, 0, false),
                    (COL_HASH32, 0x11u32.to_le_bytes().to_vec()),
                ],
                b"keep",
                Form::Chunks(3),
            ),
            item(
                0x22,
                Some(11),
                vec![
                    loc(COL_LOC, 11, 0, 0, false),
                    (COL_HASH32, 0x22u32.to_le_bytes().to_vec()),
                ],
                b"replace",
                Form::Chunks(3),
            ),
            item(
                0x33,
                Some(11),
                vec![
                    loc(COL_LOC, 11, 0, 0, false),
                    (COL_HASH32, 0x33u32.to_le_bytes().to_vec()),
                ],
                b"delete",
                Form::Chunks(3),
            ),
        ];
        synthetic(&source, &columns, 0, items, &[], &[]);
        let archive = Archive::open(&exe, &source).unwrap();
        rebuild_entries(
            &exe,
            &archive,
            Vec::new(),
            vec![EntryEdit {
                index: 1,
                bytes: b"edited".to_vec(),
                raw: false,
            }],
            vec![Deletion { index: 2 }],
            vec![Rename {
                index: 1,
                name: 0x44,
                hash32: Some(0x1234),
            }],
            &mut std::fs::File::create(&output).unwrap(),
        )
        .unwrap();
        let rebuilt = Archive::open(&exe, &output).unwrap();
        assert_eq!(rebuilt.entries.len(), 2);
        let kept = rebuilt
            .entries
            .iter()
            .find(|entry| entry.name == 0x11)
            .unwrap();
        let renamed = rebuilt
            .entries
            .iter()
            .find(|entry| entry.name == 0x44)
            .unwrap();
        assert_eq!(rebuilt.read(&exe, kept).unwrap(), b"keep");
        assert_eq!(rebuilt.read(&exe, renamed).unwrap(), b"edited");
        assert_eq!(renamed.hash32, Some(0x1234));
        assert!(!rebuilt.entries.iter().any(|entry| entry.name == 0x33));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// An entry that does not fit in what is left of its 4 KiB page starts the next one.
    #[test]
    fn entries_do_not_cross_a_page() {
        let dir = std::env::temp_dir().join(format!("vicerpf-pages-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("0.rpf");
        empty_archive(&p, &[(COL_LOC, 24), (COL_NAME, 8)]);
        let toc = std::fs::read(&p).unwrap();
        let sizes = [0x800usize, 0x900, 0x100, 0x600, 0x2000, 0x10];
        let mut items: Vec<Item> = sizes
            .iter()
            .enumerate()
            .map(|(i, &n)| {
                item(
                    i as u64,
                    None,
                    vec![loc(COL_LOC, 0xFF, 0, 0, false)],
                    &vec![1; n],
                    Form::Plain,
                )
            })
            .collect();
        items[5].align = 0x8000; // an entry's own alignment is kept
        let (_, offs) = lay_out(
            &toc,
            &Header {
                raw: toc[..0x40].try_into().unwrap(),
            },
            &items,
            &[],
        )
        .unwrap();
        for (&o, &n) in offs.iter().zip(&sizes) {
            assert!(
                o % 0x1000 == 0 || o % 0x1000 + n as u64 <= 0x1000,
                "0x{n:X} bytes at 0x{o:X}"
            );
        }
        // the second goes to the next page, the third fits after it, the fourth fills the page exactly
        assert_eq!(
            (
                offs[1] % 0x1000,
                offs[2],
                offs[3],
                (offs[3] + 0x600) % 0x1000
            ),
            (0, offs[1] + 0x900, offs[2] + 0x100, 0)
        );
        assert_eq!(offs[5], 0x8000);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Against the game's own archives (VICERPF_GAME_DIR): every chunk descriptor is the one
    /// `chunk_word` writes, and every entry given its own contents back comes out in the form the game
    /// stores it in (table format, chunk sizes, leading bytes, location).
    #[test]
    #[ignore]
    fn the_games_entries_come_out_as_they_went_in() {
        let Ok(dir) = std::env::var("VICERPF_GAME_DIR") else {
            return;
        };
        let dir = std::path::Path::new(&dir);
        let exe = Exe::load(&dir.join("game_scarlett_master.exe")).unwrap();
        let names = std::env::var("VICERPF_CHECK_ARCHIVES")
            .unwrap_or("textures.rpf;common.rpf;audio.rpf".into());
        fn walk(exe: &Exe, a: &Archive, seen: &mut HashMap<Form, (usize, usize)>) {
            let (_, raws) = a.raw_toc(exe).unwrap();
            for (i, (e, raw)) in a.entries.iter().zip(&raws).enumerate() {
                let form = form_of(e, raw);
                let lead = if e.chunks.is_empty() {
                    0
                } else {
                    e.stored
                        - e.chunks
                            .iter()
                            .map(|c| (c.stored + c.pad) as u64)
                            .sum::<u64>()
                };
                if let Some(t) = raw.iter().find(|r| r.0 == COL_CHUNKS).map(|r| &r.1) {
                    assert_eq!(t[6], 8, "{}: chunk table byte 6", a.label);
                    let mut at = 0;
                    for (k, c) in e.chunks.iter().enumerate() {
                        // zlib only where it is smaller, else stored: no other codec
                        assert!(
                            c.codec == 0 && c.stored == c.size || c.codec == 3 && c.stored < c.size,
                            "{} entry {i} chunk {k}: codec {} for {} -> {} bytes",
                            a.label,
                            c.codec,
                            c.size,
                            c.stored
                        );
                        assert_eq!(
                            chunk_word(c, t[7], at).unwrap(),
                            rd64(t, 8 + 8 * k),
                            "{} entry {i} chunk {k} (format {})",
                            a.label,
                            t[7]
                        );
                        at += (c.stored + c.pad) as u64;
                    }
                }
                // what the forms claim of the game's own entries
                match form {
                    Form::Resource(f) => assert!(
                        matches!(f, 2 | 4) && lead == 16,
                        "{} entry {i}: a resource in format {f}, lead {lead}",
                        a.label
                    ),
                    Form::Chunks(f) => assert!(
                        matches!(f, 3 | 4) && lead == 0,
                        "{} entry {i}: a file in format {f}, lead {lead}",
                        a.label
                    ),
                    _ => {}
                }
                let n = seen.entry(form).or_default();
                n.0 += 1;
                // its own contents back: a sample of each form in each archive (all would take hours)
                if a.is_archive(e) {
                    walk(
                        exe,
                        &a.nested(exe, e, &format!("{:016x}", e.name)).unwrap(),
                        seen,
                    );
                } else if n.1 < 300 && e.size <= 8 << 20 && (n.1 < 40 || e.name % 97 == 0) {
                    n.1 += 1;
                    let bytes = a.read(exe, e).unwrap();
                    let it = new_item(
                        raw.clone(),
                        Change {
                            name: e.name,
                            hash32: e.hash32,
                            ty: e.ty,
                            bytes: bytes.clone(),
                            raw: false,
                        },
                        form,
                        &|c| c == COL_CHUNKS,
                        16,
                    )
                    .unwrap();
                    let Err(stored) = &it.src else { panic!() };
                    match form {
                        Form::Resource(_) | Form::Chunks(_) => {
                            let (head, chunks) = table_of(&it);
                            assert_eq!(
                                head,
                                (e.chunks.len(), 8, e.chunk_fmt),
                                "{} entry {i}",
                                a.label
                            );
                            assert_eq!(
                                chunks.iter().map(|c| c.size).collect::<Vec<_>>(),
                                e.chunks.iter().map(|c| c.size).collect::<Vec<_>>(),
                                "{} entry {i}: chunk sizes",
                                a.label
                            );
                            let new_lead = stored.len()
                                - chunks
                                    .iter()
                                    .map(|c| (c.stored + c.pad) as usize)
                                    .sum::<usize>();
                            assert_eq!(
                                new_lead as u64, lead,
                                "{} entry {i}: leading bytes",
                                a.label
                            );
                            assert_eq!(
                                unpack(stored, new_lead, &chunks),
                                bytes,
                                "{} entry {i}",
                                a.label
                            );
                        }
                        Form::Plain => assert_eq!(
                            (stored.len() as u64, &stored[..bytes.len()]),
                            (e.stored, &bytes[..]),
                            "{} entry {i}",
                            a.label
                        ),
                        Form::Deflate => {
                            let mut out = Vec::new();
                            flate2::read::DeflateDecoder::new(&stored[..])
                                .read_to_end(&mut out)
                                .unwrap();
                            assert!(
                                stored.len() < bytes.len() && out == bytes,
                                "{} entry {i}: deflate",
                                a.label
                            );
                        }
                    }
                    // the resource location's two size words stay as they were
                    if let (Some(new), Some(old)) = (
                        it.raw.iter().find(|r| r.0 == COL_LOC_RSC),
                        raw.iter().find(|r| r.0 == COL_LOC_RSC),
                    ) {
                        assert_eq!(
                            new.1[..8],
                            old.1[..8],
                            "{} entry {i}: resource location",
                            a.label
                        );
                    }
                }
            }
        }
        for name in names.split(';') {
            let mut seen = HashMap::new(); // per form and table format: entries, and those given their contents back
            walk(
                &exe,
                &Archive::open(&exe, &dir.join(name)).unwrap(),
                &mut seen,
            );
            let mut list: Vec<_> = seen.into_iter().collect();
            list.sort_by_key(|x| x.1 .0);
            for (form, (n, done)) in list {
                println!("{name}: {form:?}: {n} entries, {done} given their contents back");
            }
        }
    }

    /// Against every archive of the game (VICERPF_GAME_DIR), from tables of contents and one small
    /// entry each: out-of-line data is accounted for (`array_runs`) in every archive but those with
    /// column 0x5A9C2ED48D5E0959 or 0xEA2E64902A50E4B8, which are refused; and in every archive
    /// with an array column, each entry's arrays, found as the game finds them, are the same in a TOC
    /// written with no change and in one written with an entry replaced by its own contents.
    #[test]
    #[ignore]
    fn the_games_arrays_come_out_as_they_went_in() {
        let Ok(dir) = std::env::var("VICERPF_GAME_DIR") else {
            return;
        };
        let dir = std::path::Path::new(&dir);
        let exe = Exe::load(&dir.join("game_scarlett_master.exe")).unwrap();
        // archives, refused, with an array column, their arrays, with an entry replaced
        fn walk(exe: &Exe, a: &Archive, n: &mut [usize; 5]) {
            let (toc, _) = a.raw_toc(exe).unwrap();
            let unknown = a
                .columns
                .iter()
                .any(|c| matches!(c.0, 0x5A9C_2ED4_8D5E_0959 | 0xEA2E_6490_2A50_E4B8));
            n[0] += 1;
            match array_runs(&a.header, &toc) {
                Err(e) => {
                    assert!(unknown, "{}: {e:#}", a.label);
                    n[1] += 1;
                }
                Ok(_) => {
                    assert!(!unknown, "{}: accepted", a.label);
                    if a.columns.iter().any(|c| ARRAY_COLUMNS.contains(&c.0)) {
                        let before = arrays(&toc);
                        n[2] += 1;
                        n[3] += before.len();
                        assert_eq!(
                            arrays(&plan(exe, a, vec![]).unwrap().0),
                            before,
                            "{}: no change",
                            a.label
                        );
                        if let Some(e) = a
                            .entries
                            .iter()
                            .find(|e| !e.chunks.is_empty() && e.stored <= 1 << 20)
                        {
                            let c = Change {
                                name: e.name,
                                hash32: e.hash32,
                                ty: e.ty,
                                bytes: a.read(exe, e).unwrap(),
                                raw: false,
                            };
                            assert_eq!(
                                arrays(&plan(exe, a, vec![c]).unwrap().0),
                                before,
                                "{}: {:016x} replaced",
                                a.label,
                                e.name
                            );
                            n[4] += 1;
                        }
                    }
                }
            }
            for e in &a.entries {
                if a.is_archive(e) {
                    walk(
                        exe,
                        &a.nested(exe, e, &format!("{:016x}", e.name)).unwrap(),
                        n,
                    );
                }
            }
        }
        // the 22 archives: in the folder and under pack/
        let mut tops = Vec::new();
        let mut dirs = vec![dir.to_path_buf()];
        while let Some(d) = dirs.pop() {
            for p in std::fs::read_dir(d).unwrap().map(|x| x.unwrap().path()) {
                if p.is_dir() {
                    dirs.push(p);
                } else if p.extension().is_some_and(|x| x == "rpf") {
                    tops.push(p);
                }
            }
        }
        tops.sort();
        let mut n = [0; 5];
        for p in tops {
            walk(&exe, &Archive::open(&exe, &p).unwrap(), &mut n);
        }
        println!("{} archives, {} refused; {} with an array column: {} arrays the same with no change, and with an entry replaced in {}", n[0], n[1], n[2], n[3], n[4]);
        assert!(n[2] > 0);
    }

    #[test]
    fn archives_round_trip_through_rebuilds() {
        let exe = Exe::empty();
        let dir = std::env::temp_dir().join(format!("vicerpf-write-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (p0, p1, p2) = (dir.join("0.rpf"), dir.join("1.rpf"), dir.join("2.rpf"));
        empty_archive(
            &p0,
            &[
                (COL_LOC, 24),
                (COL_NAME, 8),
                (COL_HASH32, 4),
                (COL_CHUNKS, 8),
            ],
        );
        let a0 = Archive::open(&exe, &p0).unwrap();
        assert!(a0.entries.is_empty());
        // two entries: one compressible over several chunks, one small
        let big: Vec<u8> = (0..200_000u32).map(|i| (i / 7 % 251) as u8).collect();
        let (n1, n2) = (
            crate::hash::name64("data/big"),
            crate::hash::name64("small.txt"),
        );
        let add = vec![
            Change {
                name: n1,
                hash32: Some(crate::hash::joaat("data/big")),
                ty: Some(11),
                bytes: big.clone(),
                raw: false,
            },
            Change {
                name: n2,
                hash32: None,
                ty: None,
                bytes: b"hi".to_vec(),
                raw: false,
            },
        ];
        rebuild(&exe, &a0, add, &mut std::fs::File::create(&p1).unwrap()).unwrap();
        let a1 = Archive::open(&exe, &p1).unwrap();
        assert_eq!(a1.entries.len(), 2);
        let get = |a: &Archive, n: u64| {
            a.read(&exe, a.entries.iter().find(|e| e.name == n).unwrap())
                .unwrap()
        };
        assert_eq!((get(&a1, n1), get(&a1, n2)), (big.clone(), b"hi".to_vec()));
        let e1 = a1.entries.iter().find(|e| e.name == n1).unwrap();
        assert_eq!(
            (e1.ty, e1.chunks.len(), e1.hash32),
            (Some(11), 4, Some(crate::hash::joaat("data/big")))
        );
        // replace one: the other keeps its stored bytes
        let rep = vec![Change {
            name: n2,
            hash32: None,
            ty: None,
            bytes: b"changed".to_vec(),
            raw: true,
        }];
        rebuild(&exe, &a1, rep, &mut std::fs::File::create(&p2).unwrap()).unwrap();
        let a2 = Archive::open(&exe, &p2).unwrap();
        assert_eq!((get(&a2, n1), get(&a2, n2)), (big, b"changed".to_vec()));
        let _ = std::fs::remove_dir_all(dir); // the archives stay mapped (Windows keeps them) until exit
    }
}
