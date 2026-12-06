//! `vicerpf verify`: what can be checked of an archive without the game.
//!
//! - the TOC decrypts and parses (opening the archive does that);
//! - the signature (TOC chunk 6) verifies under the executable's RSA key: PKCS#1 v1.5 SHA-256 over
//!   SHA-256 of the signed bytes (docs/FORMAT.md, "Signature");
//! - every entry lies inside the archive and no two overlap;
//! - the game could place every resource in memory (`placement`): the check that tells an archive the
//!   game loads from one it stops on;
//! - named entries agree with their joaat column;
//! - with `--data`, every entry decodes to its size (zlib's Adler-32 checks compressed contents).

use crate::exe::Exe;
use crate::hash;
use crate::names::Names;
use crate::rpf::{Archive, Entry};
use num_bigint::BigUint;
use rayon::prelude::*;
use sha2::{Digest, Sha256};

/// DigestInfo of a SHA-256 hash, ahead of the 32 hash bytes (RFC 8017 9.2).
const SHA256_INFO: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// The SHA-256 digest a signature carries, if it decodes under `n`, `e` as PKCS#1 v1.5.
pub fn signed_digest(sig: &[u8], n: &[u8], e: &[u8]) -> Option<[u8; 32]> {
    let (n, s) = (BigUint::from_bytes_be(n), BigUint::from_bytes_be(sig));
    if s >= n {
        return None;
    }
    let m = s.modpow(&BigUint::from_bytes_be(e), &n).to_bytes_be();
    // to_bytes_be drops the leading 00: 01 ff .. ff 00 DigestInfo digest
    let k = (n.bits() as usize).div_ceil(8);
    let pad = k.checked_sub(1 + 1 + SHA256_INFO.len() + 32 + 1)?;
    let ok = m.len() == k - 1
        && m[0] == 1
        && m[1..pad + 1].iter().all(|&b| b == 0xff)
        && m[pad + 1] == 0
        && m[pad + 2..pad + 2 + 19] == SHA256_INFO;
    ok.then(|| m[m.len() - 32..].try_into().unwrap())
}

/// Why the game could not place resource `e` in memory, if it could not. It reads a resource from 16
/// bytes into the entry (0x1425934B8) and pours the chunks, in table order, into at most four blocks
/// whose sizes come from the two block sizes alone (0x144EFCAA0, 0x1428C97C0): the chunks must fill
/// each block exactly, and a chunk that is not zlib is copied as it is. All 1,153,560 resources of
/// 1.0.2.1 pass; one stored as a file's 64 KiB chunks (vicerpf up to 0.2.1) stopped the game on an
/// assertion in the pointer fix-up 0x144DA62D0.
///
/// Not judged: a resource without a chunk table (the game reads one as plain bytes, a read per block;
/// no archive of 1.0.2.1 has one, so what it then needs is not known). Stricter than the game: a chunk
/// that is not zlib must be stored at its full size, as every such chunk of the game's archives is.
pub fn placement(e: &Entry) -> Option<String> {
    if e.virt == 0 || e.chunks.is_empty() {
        return None;
    }
    let lead = e.stored as i64
        - e.chunks
            .iter()
            .map(|c| (c.stored + c.pad) as i64)
            .sum::<i64>();
    if lead != 16 {
        return Some(format!(
            "its chunks start {lead} bytes into the entry, and the game reads them from 16"
        ));
    }
    if let Some(c) = e.chunks.iter().find(|c| c.codec != 3 && c.stored != c.size) {
        return Some(format!(
            "a chunk of {} bytes stored as it is in {}",
            c.size, c.stored
        ));
    }
    let phys = e.size.saturating_sub(e.virt);
    let mut sizes = e.chunks.iter().map(|c| c.size as u64);
    for block in [
        e.virt & 0x7FFF_0000,
        e.virt & 0xFFF0,
        phys & 0xFFFF_0000,
        phys & 0xFFF0,
    ]
    .into_iter()
    .filter(|&b| b != 0)
    {
        let mut at = 0;
        while at < block {
            match sizes.next() {
                Some(n) => at += n,
                None => {
                    return Some(format!(
                        "its chunks end {} bytes short of a memory block of {block}",
                        block - at
                    ))
                }
            }
        }
        if at != block {
            return Some(format!(
                "a chunk crosses the end of a memory block of {block} bytes"
            ));
        }
    }
    sizes
        .next()
        .map(|_| "more chunks than its memory blocks hold".into())
}

/// Problems found in `a`, one line each.
pub fn archive(exe: &Exe, names: &Names, a: &Archive, data: bool) -> Vec<String> {
    let mut bad = Vec::new();
    match a.toc_chunks.iter().find(|c| c.0 == 6) {
        None => bad.push("no signature chunk".into()),
        Some((_, c)) if c.len() < 4 + 256 => bad.push("signature chunk too short".into()),
        Some((_, c)) => {
            let key = u16::from_le_bytes([c[2], c[3]]) as u32;
            match exe.rsa(key) {
                None => bad.push(format!("no RSA key {key} in the executable")),
                Some(k) => {
                    let sig = &c[4..4 + k.n.len().min(c.len() - 4)];
                    match (signed_digest(sig, &k.n, &k.e), a.signed_message(exe, sig.len())) {
                        (None, _) => bad.push(format!("signature does not decode under RSA key {key}")),
                        (_, Err(err)) => bad.push(format!("signed bytes: {err:#}")),
                        (_, Ok(None)) => bad.push("no signature chunk".into()),
                        // the verifier hashes the message it is given, which is already a digest
                        (Some(want), Ok(Some(m))) if Sha256::digest(Sha256::digest(&m)).as_slice() != want => {
                            bad.push(if a.header.crypt() == 0 {
                                "signature does not match (TOC in the clear: an archive vicerpf wrote, which the game loads only with the mod loader's signature switch)".into()
                            } else {
                                "signature does not match the archive".into()
                            })
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    let mut spans: Vec<(u64, u64, u64)> = a
        .entries
        .iter()
        .filter(|e| e.stored > 0)
        .map(|e| (e.offset, e.offset + e.stored, e.name))
        .collect();
    spans.sort_unstable();
    for (i, &(start, end, name)) in spans.iter().enumerate() {
        if end > a.len {
            bad.push(format!(
                "{name:016x}: ends at 0x{end:X}, past the archive (0x{:X})",
                a.len
            ));
        }
        if let Some(&(_, prev_end, prev)) = i.checked_sub(1).map(|j| &spans[j]) {
            if start < prev_end {
                bad.push(format!("{name:016x} overlaps {prev:016x}"));
            }
        }
    }
    for e in &a.entries {
        if let Some(why) = placement(e) {
            let name = names
                .get(e.name)
                .map_or(format!("{:016x}", e.name), str::to_string);
            bad.push(format!(
                "{name}: the game cannot place this resource: {why}"
            ));
        }
        if let (Some(n), Some(h)) = (names.get(e.name), e.hash32) {
            if hash::joaat(n) != h {
                bad.push(format!("{n}: joaat column {h:08x} does not match the name"));
            }
        }
    }
    if data {
        bad.extend(
            a.entries
                .par_iter()
                .filter(|e| e.ty != Some(0) && !a.is_archive(e))
                .filter_map(|e| match a.read(exe, e) {
                    Ok(d) if d.len() as u64 == e.size => None,
                    Ok(d) => Some(format!(
                        "{:016x}: decodes to {} bytes, not {}",
                        e.name,
                        d.len(),
                        e.size
                    )),
                    Err(err) => Some(format!("{:016x}: {err:#}", e.name)),
                })
                .collect::<Vec<_>>(),
        );
    }
    bad
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpf::Chunk;

    #[test]
    fn resources_must_fill_their_memory_blocks() {
        let chunk = |size: u32, stored: u32, codec: u8| Chunk {
            stored,
            pad: stored.wrapping_neg() & 15,
            size,
            codec,
        };
        let resource = |virt: u64, phys: u64, lead: u64, chunks: Vec<Chunk>| Entry {
            name: 1,
            hash32: None,
            ty: Some(5),
            offset: 0,
            size: virt + phys,
            stored: lead
                + chunks
                    .iter()
                    .map(|c| (c.stored + c.pad) as u64)
                    .sum::<u64>(),
            cipher: None,
            chunks,
            chunk_fmt: 2,
            digest: None,
            virt,
        };
        // as the game stores a texture dictionary: the virtual block, then the 64 KiB part and the rest
        // of the physical block; a stored chunk counts like a zlib one
        let good = resource(
            272,
            0x1_1000,
            16,
            vec![
                chunk(272, 120, 3),
                chunk(0x1_0000, 900, 3),
                chunk(0x1000, 0x1000, 0),
            ],
        );
        assert_eq!(placement(&good), None);
        // pieces of the cap share one block (a 96 MiB virtual block as three chunks of 32 MiB)
        assert_eq!(
            placement(&resource(
                0x600_0000,
                0,
                16,
                vec![chunk(0x200_0000, 64, 3); 3]
            )),
            None
        );
        // as vicerpf 0.2.1 stored one: a file's chunks, with nothing ahead of them
        let old = resource(
            272,
            0x1_1000,
            0,
            vec![chunk(0x1_0000, 800, 3), chunk(0x1110, 300, 3)],
        );
        assert!(
            placement(&old).unwrap().contains("start 0 bytes"),
            "{:?}",
            placement(&old)
        );
        // more than 16 bytes ahead is as wrong as fewer
        assert!(placement(&Entry {
            stored: good.stored + 16,
            ..good.clone()
        })
        .unwrap()
        .contains("start 32 bytes"));
        // a virtual block with a 64 KiB part and a rest is two blocks, the 64 KiB part first
        assert_eq!(
            placement(&resource(
                0x1_0110,
                0,
                16,
                vec![chunk(0x1_0000, 500, 3), chunk(0x110, 0x110, 0)]
            )),
            None
        );
        assert!(placement(&resource(
            0x1_0110,
            0,
            16,
            vec![chunk(0x110, 0x110, 0), chunk(0x1_0000, 500, 3)]
        ))
        .unwrap()
        .contains("crosses"));
        // any codec but zlib is a plain copy
        assert!(placement(&resource(272, 0, 16, vec![chunk(272, 120, 1)]))
            .unwrap()
            .contains("stored as it is"));
        let across = resource(
            272,
            0x1_1000,
            16,
            vec![chunk(0x1_0000, 800, 3), chunk(0x1110, 300, 3)],
        );
        assert!(
            placement(&across).unwrap().contains("crosses"),
            "{:?}",
            placement(&across)
        );
        let short = resource(
            272,
            0x1_1000,
            16,
            vec![chunk(272, 120, 3), chunk(0x1_0000, 900, 3)],
        );
        assert!(
            placement(&short).unwrap().contains("short"),
            "{:?}",
            placement(&short)
        );
        let extra = resource(272, 0, 16, vec![chunk(272, 120, 3), chunk(16, 16, 0)]);
        assert!(
            placement(&extra).unwrap().contains("more chunks"),
            "{:?}",
            placement(&extra)
        );
        let stored = resource(272, 0, 16, vec![chunk(272, 120, 0)]);
        assert!(
            placement(&stored).unwrap().contains("stored as it is"),
            "{:?}",
            placement(&stored)
        );
        // a file, and a resource without a chunk table, are not judged
        assert_eq!(
            placement(&Entry {
                virt: 0,
                ..old.clone()
            }),
            None
        );
        assert_eq!(
            placement(&Entry {
                chunks: Vec::new(),
                ..old
            }),
            None
        );
    }

    #[test]
    fn pkcs1_blocks_decode_only_with_the_right_shape() {
        // e = 1 leaves the block as it is, which tests the padding check without a real key
        let n = vec![0xffu8; 256];
        let mut m = vec![0u8, 1];
        m.resize(256 - 19 - 32 - 1, 0xff);
        m.push(0);
        m.extend(SHA256_INFO);
        m.extend([7u8; 32]);
        assert_eq!(signed_digest(&m, &n, &[1]), Some([7; 32]));
        let mut bad = m.clone();
        bad[5] = 0;
        assert_eq!(signed_digest(&bad, &n, &[1]), None);
    }
}
