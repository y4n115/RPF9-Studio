//! Key material and cipher tables, read from the user's own `game_scarlett_master.exe` at run time.
//! Nothing from the game is stored in this repository.
//!
//! The game's archive cipher is AES-256 in a table-driven ("white-box"-packaged) form: each key is a
//! 4340-byte blob (u32 magic, 60 round-key words, 16 x 256 output-byte tables) and the input byte
//! tables and T-tables are static data in `.rdata`. See docs/FORMAT.md.
//!
//! No address is fixed: everything is found by its shape in `.rdata`, so other builds load too.
//! - key records `{ u64 id << 32 | flags << 24, u64 blob VA, u64 length }`: AES blobs (flags 2, 4340
//!   bytes, magic 0x4E3B9B8E or 0x2718CE5D) and RSA public keys (flags 5, DER);
//! - the extension table: 19 pointers to short strings, the first "rpf";
//! - the cipher tables: 16 consecutive 256-byte permutations (input tables), the T-tables after them.
//!   The executable holds several such sets. The one that decrypts, and the fixed IVs of the TOC, are
//!   settled on the first archive opened: the right set and IV turn its first encrypted block into a
//!   chunk directory. The one that encrypts (file data, CTR) is settled on the first encrypted
//!   compressed entry read: it is the set that makes the entry's first chunk inflate.

use anyhow::{bail, ensure, Context, Result};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

pub const MAGIC_DEC: u32 = 0x4E3B_9B8E; // key blob for CBC decryption (alg 0x10)
pub const MAGIC_ENC: u32 = 0x2718_CE5D; // key blob for CTR (alg 0x11): the encrypt direction
const BLOB_LEN: u64 = 4340;
const EXT_TYPES: usize = 0x13;

/// One direction's tables: 16 x 256 input bytes and the 16 T-tables after them.
pub struct TableSet {
    pub inb: [[u8; 256]; 16],
    pub t: Vec<[u32; 256]>,
}

pub struct Key {
    pub magic: u32,
    pub rk: [u32; 60],
    pub fin: Vec<[u8; 256]>,
}

/// An RSA public key: big-endian modulus and exponent.
pub struct Rsa {
    pub n: Vec<u8>,
    pub e: Vec<u8>,
}

pub struct Exe {
    rdata: Vec<u8>,
    sets: Vec<usize>, // .rdata offsets of the input-table sets, in address order
    dec: OnceLock<TableSet>,
    enc: OnceLock<TableSet>,
    ivs: Mutex<HashMap<u8, [u8; 16]>>, // TOC IVs by cipher type, as found
    keys: HashMap<u32, Key>,           // flags-2 keys by id
    rsa: HashMap<u32, Rsa>,            // flags-5 keys by id
    exts: Vec<String>,
}

fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn u64le(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

/// `.rdata` of a PE read through `read(offset, len)`, and its virtual address (image base included).
fn read_rdata(read: &dyn Fn(u64, usize) -> Result<Vec<u8>>) -> Result<(u64, Vec<u8>)> {
    let head = read(0, 0x1000)?;
    ensure!(head.len() == 0x1000 && &head[..2] == b"MZ", "not a PE file");
    let pe = u32le(&head, 0x3C) as usize;
    ensure!(
        pe + 0x200 < head.len() && &head[pe..pe + 4] == b"PE\0\0",
        "not a PE file"
    );
    let sections = u16::from_le_bytes([head[pe + 6], head[pe + 7]]) as usize;
    let opt = u16::from_le_bytes([head[pe + 20], head[pe + 21]]) as usize;
    let image_base = u64le(&head, pe + 24 + 24);
    for i in 0..sections {
        let s = pe + 24 + opt + i * 40;
        if &head[s..s + 6] == b".rdata" {
            let (vsize, va, rsize, raw) = (
                u32le(&head, s + 8),
                u32le(&head, s + 12),
                u32le(&head, s + 16),
                u32le(&head, s + 20),
            );
            let mut bytes = read(raw as u64, rsize as usize)?;
            ensure!(bytes.len() == rsize as usize, "short .rdata");
            bytes.resize(rsize.max(vsize) as usize, 0);
            return Ok((image_base + va as u64, bytes));
        }
    }
    bail!("no .rdata section")
}

/// Whether the 16 rows of 256 bytes at `o` are each a permutation of 0..=255.
fn permutations(b: &[u8], o: usize) -> bool {
    o + 16 * 256 <= b.len()
        && (0..16).all(|r| {
            let mut seen = [0u64; 4];
            b[o + r * 256..o + (r + 1) * 256].iter().all(|&x| {
                let (w, bit) = ((x >> 6) as usize, 1u64 << (x & 63));
                let new = seen[w] & bit == 0;
                seen[w] |= bit;
                new
            })
        })
}

/// The modulus and exponent of a DER SubjectPublicKeyInfo (or bare RSAPublicKey).
fn parse_rsa(der: &[u8]) -> Option<Rsa> {
    fn int(b: &[u8], at: usize) -> Option<(Vec<u8>, usize)> {
        if *b.get(at)? != 2 {
            return None;
        }
        let (len, hdr) = match *b.get(at + 1)? {
            l if l < 0x80 => (l as usize, 2),
            0x81 => (*b.get(at + 2)? as usize, 3),
            0x82 => (
                u16::from_be_bytes([*b.get(at + 2)?, *b.get(at + 3)?]) as usize,
                4,
            ),
            _ => return None,
        };
        let v = b.get(at + hdr..at + hdr + len)?;
        let v = v.strip_prefix(&[0]).unwrap_or(v);
        Some((v.to_vec(), at + hdr + len))
    }
    // the modulus is the first long INTEGER; the exponent follows it
    let start = (0..der.len().saturating_sub(4)).find(|&i| {
        der[i] == 2 && der[i + 1] == 0x82 && u16::from_be_bytes([der[i + 2], der[i + 3]]) >= 0x81
    })?;
    let (n, next) = int(der, start)?;
    let (e, _) = int(der, next)?;
    (n.len() >= 128).then_some(Rsa { n, e })
}

impl Exe {
    pub fn load(path: &Path) -> Result<Exe> {
        use std::io::{Read, Seek, SeekFrom};
        let f = std::cell::RefCell::new(
            std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?,
        );
        let read = |off: u64, len: usize| -> Result<Vec<u8>> {
            let mut f = f.borrow_mut();
            f.seek(SeekFrom::Start(off))?;
            let mut b = vec![0u8; len];
            f.read_exact(&mut b)?;
            Ok(b)
        };
        Exe::load_with(&read).with_context(|| format!("reading {}", path.display()))
    }

    /// The keys and tables of the executable read through `read(offset, len)` (the web build reads a
    /// browser `File`).
    pub fn load_with(read: &dyn Fn(u64, usize) -> Result<Vec<u8>>) -> Result<Exe> {
        let (va, rd) = read_rdata(read)?;
        let at = |addr: u64, len: usize| -> Option<&[u8]> {
            let o = addr.checked_sub(va)? as usize;
            rd.get(o..o.checked_add(len)?)
        };
        // key records
        let (mut keys, mut rsa) = (HashMap::new(), HashMap::new());
        for o in (0..rd.len().saturating_sub(24)).step_by(8) {
            let (tag, blob, len) = (u64le(&rd, o), u64le(&rd, o + 8), u64le(&rd, o + 16));
            let (id, flags) = ((tag >> 32) as u32, (tag >> 24) & 0xFF);
            if tag & 0xFF_FFFF != 0 {
                continue;
            }
            if flags == 2 && len == BLOB_LEN {
                let Some(b) = at(blob, BLOB_LEN as usize) else {
                    continue;
                };
                let magic = u32le(b, 0);
                if magic == MAGIC_DEC || magic == MAGIC_ENC {
                    keys.insert(
                        id,
                        Key {
                            magic,
                            rk: std::array::from_fn(|w| u32le(b, 4 + w * 4)),
                            fin: (0..16)
                                .map(|t| b[244 + t * 256..244 + (t + 1) * 256].try_into().unwrap())
                                .collect(),
                        },
                    );
                }
            } else if flags == 5 && (128..=1024).contains(&len) {
                if let Some(k) = at(blob, len as usize)
                    .filter(|b| b[0] == 0x30)
                    .and_then(parse_rsa)
                {
                    rsa.insert(id, k);
                }
            }
        }
        ensure!(
            keys.contains_key(&0x1000_0001),
            "no archive keys found (not a GTA VI executable?)"
        );
        // the extension table
        let short = |p: u64| -> Option<String> {
            let b = at(p, 8)?;
            let n = b.iter().position(|&c| c == 0)?;
            (2..=6)
                .contains(&n)
                .then(|| String::from_utf8_lossy(&b[..n]).into_owned())
        };
        let exts = (0..rd.len().saturating_sub(EXT_TYPES * 8))
            .step_by(8)
            .find_map(|o| {
                if short(u64le(&rd, o)).as_deref() != Some("rpf") {
                    return None;
                }
                (0..EXT_TYPES)
                    .map(|t| short(u64le(&rd, o + t * 8)))
                    .collect::<Option<Vec<_>>>()
            })
            .context("no file type table found")?;
        // the input-table sets (16-byte aligned; key blobs' own tables are not)
        let mut sets = Vec::new();
        let mut o = 0;
        while o + 0x1000 + 16 * 1024 <= rd.len() {
            if permutations(&rd, o) {
                sets.push(o);
                o += 0x1000;
            } else {
                o += 16;
            }
        }
        ensure!(sets.len() >= 2, "no cipher tables found");
        Ok(Exe {
            rdata: rd,
            sets,
            dec: OnceLock::new(),
            enc: OnceLock::new(),
            ivs: Mutex::new(HashMap::new()),
            keys,
            rsa,
            exts,
        })
    }

    fn table_set(&self, o: usize) -> TableSet {
        let rd = &self.rdata;
        TableSet {
            inb: std::array::from_fn(|i| rd[o + i * 256..o + (i + 1) * 256].try_into().unwrap()),
            t: (0..16)
                .map(|i| std::array::from_fn(|j| u32le(rd, o + 0x1000 + i * 1024 + j * 4)))
                .collect(),
        }
    }

    /// The decrypting tables: settled by the first TOC decrypted (`toc_iv`), else the first set.
    pub fn dec(&self) -> &TableSet {
        self.dec.get_or_init(|| self.table_set(self.sets[0]))
    }

    /// The encrypting tables: settled by `settle_enc`, else the set 0xA000 bytes after the decrypting
    /// one (as in 1.0.2.1).
    pub fn enc(&self) -> &TableSet {
        self.enc.get_or_init(|| {
            let d = self
                .sets
                .iter()
                .position(|&o| self.table_set(o).inb == self.dec().inb)
                .unwrap_or(0);
            let guess = self
                .sets
                .iter()
                .find(|&&o| o == self.sets[d] + 0xA000)
                .copied()
                .unwrap_or(self.sets[(d + 1) % self.sets.len()]);
            self.table_set(guess)
        })
    }

    /// Settles the encrypting tables, unless done: the first set for which `works` holds.
    pub fn settle_enc(&self, works: impl Fn(&TableSet) -> bool) {
        if self.enc.get().is_some() {
            return;
        }
        if let Some(t) = self
            .sets
            .iter()
            .map(|&o| self.table_set(o))
            .find(|t| works(t))
        {
            let _ = self.enc.set(t);
        }
    }

    /// The fixed IV of TOC cipher type `ty`, whose first encrypted block is `c0`: the 16 bytes of
    /// `.rdata` that turn it into the start of a chunk directory ({ id, 0, offset 0 }, { id, 0, offset }).
    pub fn toc_iv(&self, ty: u8, key: &Key, c0: &[u8; 16]) -> Result<[u8; 16]> {
        let mut ivs = self.ivs.lock().unwrap();
        if let Some(iv) = ivs.get(&ty) {
            return Ok(*iv);
        }
        let plausible = |p: &[u8]| {
            let (id0, id1) = (
                u16::from_le_bytes([p[0], p[1]]),
                u16::from_le_bytes([p[8], p[9]]),
            );
            let off1 = u32le(p, 12);
            (1..=32).contains(&id0)
                && (1..=32).contains(&id1)
                && p[2..8].iter().all(|&b| b == 0)
                && p[10..12] == [0, 0]
                && off1 > 0
                && off1 < 0x1000
                && off1 % 8 == 0
        };
        let candidates: Vec<Option<usize>> = if self.dec.get().is_some() {
            vec![None]
        } else {
            self.sets.iter().map(|&o| Some(o)).collect()
        };
        for cand in candidates {
            let built = cand.map(|o| self.table_set(o));
            let t = built.as_ref().unwrap_or_else(|| self.dec());
            let mut d = *c0;
            crate::crypto::cbc_decrypt(t, key, &[0; 16], &mut d);
            let found = (0..self.rdata.len() - 16).step_by(16).find_map(|o| {
                let iv: [u8; 16] = self.rdata[o..o + 16].try_into().unwrap();
                let p: Vec<u8> = d.iter().zip(&iv).map(|(a, b)| a ^ b).collect();
                plausible(&p).then_some(iv)
            });
            if let Some(iv) = found {
                if let Some(t) = built {
                    let _ = self.dec.set(t);
                }
                ivs.insert(ty, iv);
                return Ok(iv);
            }
        }
        bail!("no IV for TOC cipher type {ty} in the executable")
    }

    pub fn key(&self, id: u32, magic: u32) -> Result<&Key> {
        let k = self
            .keys
            .get(&id)
            .with_context(|| format!("no key 0x{id:08X} in the executable"))?;
        ensure!(
            k.magic == magic,
            "key 0x{id:08X} is of another kind (magic {:08X})",
            k.magic
        );
        Ok(k)
    }

    /// RSA public key `id` (signature keys).
    pub fn rsa(&self, id: u32) -> Option<&Rsa> {
        self.rsa.get(&id)
    }

    /// The extension of file type `ty` ("rpf", "ztd", ...). Types past the table are registered at run
    /// time by the game and have none here.
    pub fn ext(&self, ty: u8) -> Option<&str> {
        self.exts.get(ty as usize).map(String::as_str)
    }

    /// No keys or tables: enough for archives in the clear (tests).
    #[doc(hidden)]
    pub fn empty() -> Exe {
        Exe {
            rdata: Vec::new(),
            sets: Vec::new(),
            dec: OnceLock::new(),
            enc: OnceLock::new(),
            ivs: Mutex::new(HashMap::new()),
            keys: HashMap::new(),
            rsa: HashMap::new(),
            exts: Vec::new(),
        }
    }

    /// The executable beside or above `start` (an archive or the game folder).
    pub fn find(start: &Path) -> Result<PathBuf> {
        let mut dir = if start.is_dir() {
            Some(start)
        } else {
            start.parent()
        };
        while let Some(d) = dir {
            let p = d.join("game_scarlett_master.exe");
            if p.is_file() {
                return Ok(p);
            }
            dir = d.parent();
        }
        bail!(
            "game_scarlett_master.exe not found above {}: pass --exe",
            start.display()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsa_keys_and_permutations_are_recognised() {
        // SubjectPublicKeyInfo shape with a 129-byte modulus (leading 0) and e = 65537
        let mut der = vec![
            0x30, 0x81, 0x9f, 0x30, 0x0d, 0x06, 0x09, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0x05, 0x00, 0x03,
            0x81, 0x8d, 0x00, 0x30, 0x81, 0x89,
        ];
        der.extend([0x02, 0x82, 0x00, 0x81, 0x00]);
        der.extend([0xC5; 128]);
        der.extend([0x02, 0x03, 0x01, 0x00, 0x01]);
        let k = parse_rsa(&der).unwrap();
        assert_eq!(
            (k.n.len(), k.n[0], k.e.as_slice()),
            (128, 0xC5, &[1u8, 0, 1][..])
        );
        let mut perm = vec![0u8; 16 * 256];
        for (i, b) in perm.iter_mut().enumerate() {
            *b = (i % 256) as u8 ^ 0x5A;
        }
        assert!(permutations(&perm, 0));
        perm[3] = perm[4];
        assert!(!permutations(&perm, 0));
    }

    /// The scans find what the fixed addresses of 1.0.2.1 held (VICERPF_GAME_DIR).
    #[test]
    fn scans_find_the_1_0_2_1_tables() {
        let Ok(dir) = std::env::var("VICERPF_GAME_DIR") else {
            return;
        };
        let exe = Exe::load(&Path::new(&dir).join("game_scarlett_master.exe")).unwrap();
        assert_eq!(exe.ext(1), Some("zmf"));
        assert_eq!(exe.ext(0x12), Some("zvert"));
        assert_eq!(
            exe.rsa(1).map(|k| (k.n.len(), k.e.clone())),
            Some((256, vec![1, 0, 1]))
        );
        // the decrypting tables at 0x146036F30, those for encryption at 0x146040F30 (.rdata at 0x145F41000)
        assert!(
            exe.sets.contains(&(0x603_6F30 - 0x5F4_1000))
                && exe.sets.contains(&(0x604_0F30 - 0x5F4_1000))
        );
        assert_eq!(exe.keys.len(), 18); // 10 decrypting (CBC) and 8 encrypting (CTR) blobs
    }
}
