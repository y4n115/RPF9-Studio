//! The game's AES-256 block functions (0x145642C50 decrypt, 0x1456437C0 encrypt), CBC decryption
//! (alg 0x10, TOC) and striped CTR (alg 0x11, file data). Table layout: see exe.rs.

use crate::exe::{Key, TableSet};

fn rounds(input: &[u8; 16], key: &Key, ts: &TableSet, dec: bool) -> [u8; 16] {
    let (rk, inb, t) = (&key.rk, &ts.inb, &ts.t);
    let mut s: [u32; 4] = std::array::from_fn(|w| {
        (inb[4 * w][input[4 * w] as usize] as u32) << 24
            | (inb[4 * w + 1][input[4 * w + 1] as usize] as u32) << 16
            | (inb[4 * w + 2][input[4 * w + 2] as usize] as u32) << 8
            | inb[4 * w + 3][input[4 * w + 3] as usize] as u32
    });
    for w in 0..4 {
        s[w] ^= rk[w];
    }
    // Output column c, row r: table (4c + 13r) % 16 over column (c - r) when decrypting,
    // (4c + 5r) % 16 over column (c + r) when encrypting (inverse / forward ShiftRows).
    let (mul, sign) = if dec { (13, 3) } else { (5, 1) };
    let mut k = 4;
    for _ in 0..13 {
        s = std::array::from_fn(|c| {
            (0..4).fold(rk[k + c], |acc, r| {
                let col = (c + sign * r) % 4;
                acc ^ t[(4 * c + mul * r) % 16][((s[col] >> (24 - 8 * r)) & 0xFF) as usize]
            })
        });
        k += 4;
    }
    std::array::from_fn(|i| {
        let (c, r) = (i / 4, i % 4);
        key.fin[i][((s[(c + sign * r) % 4] >> (24 - 8 * r)) & 0xFF) as usize]
    })
}

pub fn cbc_decrypt(t: &TableSet, key: &Key, iv: &[u8; 16], data: &mut [u8]) {
    let mut prev = *iv;
    for block in data.chunks_exact_mut(16) {
        let c: [u8; 16] = (&*block).try_into().unwrap();
        let p = rounds(&c, key, t, true);
        for i in 0..16 {
            block[i] = p[i] ^ prev[i];
        }
        prev = c;
    }
}

/// The spans of a file that are encrypted (0x1428CEBC0, 0x141616150): the first `head` bytes, then
/// `enc` of every `enc + skip`, then all of the last `tail`.
pub fn stripes(len: u64, head: u64, enc: u64, skip: u64, tail: u64) -> Vec<(u64, u64)> {
    let head = head.min(len);
    let striped_end = len.saturating_sub(tail).max(head);
    let mut out = Vec::new();
    if head > 0 {
        out.push((0, head));
    }
    let mut pos = head;
    while enc > 0 && pos < striped_end {
        out.push((pos, (pos + enc).min(striped_end)));
        pos += enc + skip;
    }
    if striped_end < len {
        out.push((striped_end, len));
    }
    out
}

/// CTR over the stripes, the counter (big-endian, 128-bit) following the byte position in the file.
pub fn ctr_stripes(
    t: &TableSet,
    key: &Key,
    iv: &[u8; 16],
    data: &mut [u8],
    [head, enc, skip, tail]: [u64; 4],
) {
    let iv = u128::from_be_bytes(*iv);
    for (a, b) in stripes(data.len() as u64, head, enc, skip, tail) {
        let mut pos = a;
        while pos < b {
            let ks = rounds(
                &iv.wrapping_add((pos / 16) as u128).to_be_bytes(),
                key,
                t,
                false,
            );
            let end = b.min((pos / 16 + 1) * 16);
            for p in pos..end {
                data[p as usize] ^= ks[(p % 16) as usize];
            }
            pos = end;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exe::{Key, TableSet};

    // ---- a white-box-shaped AES-256 built from the standard cipher, for a made-up key ----

    fn xt(a: u8) -> u8 {
        (a << 1) ^ if a & 0x80 != 0 { 0x1B } else { 0 }
    }
    fn mul(mut a: u8, mut b: u8) -> u8 {
        let mut r = 0;
        while b != 0 {
            if b & 1 != 0 {
                r ^= a
            }
            a = xt(a);
            b >>= 1
        }
        r
    }
    fn sbox() -> [u8; 256] {
        std::array::from_fn(|x| {
            let inv = if x == 0 {
                0
            } else {
                (1..=255u8).find(|&y| mul(x as u8, y) == 1).unwrap()
            };
            let mut s = inv;
            for k in 1..5 {
                s ^= inv.rotate_left(k)
            }
            s ^ 0x63
        })
    }
    fn word(b: [u8; 4]) -> u32 {
        u32::from_be_bytes(b)
    }
    fn byte(w: u32, r: usize) -> u8 {
        (w >> (24 - 8 * r)) as u8
    }

    /// Key expansion (FIPS 197): 60 words.
    fn expand(key: &[u8; 32], s: &[u8; 256]) -> [u32; 60] {
        let mut w = [0u32; 60];
        let mut rcon = 1u8;
        for i in 0..60 {
            w[i] = if i < 8 {
                word(key[4 * i..4 * i + 4].try_into().unwrap())
            } else {
                let mut t = w[i - 1];
                if i % 8 == 0 {
                    t = word([
                        s[byte(t, 1) as usize],
                        s[byte(t, 2) as usize],
                        s[byte(t, 3) as usize],
                        s[byte(t, 0) as usize],
                    ]) ^ (rcon as u32) << 24;
                    rcon = xt(rcon);
                } else if i % 8 == 4 {
                    t = word([
                        s[byte(t, 0) as usize],
                        s[byte(t, 1) as usize],
                        s[byte(t, 2) as usize],
                        s[byte(t, 3) as usize],
                    ]);
                }
                w[i - 8] ^ t
            };
        }
        w
    }

    /// Tables and key blob in the game's layout that compute AES-256 with `key`: (decrypting set and
    /// key, encrypting set and key).
    fn whitebox(key: &[u8; 32]) -> (TableSet, Key, TableSet, Key) {
        let s = sbox();
        let mut si = [0u8; 256];
        for x in 0..256 {
            si[s[x] as usize] = x as u8
        }
        let w = expand(key, &s);
        let ident = std::array::from_fn(|_| std::array::from_fn(|x| x as u8));
        let te0: [u32; 256] =
            std::array::from_fn(|x| word([mul(s[x], 2), s[x], s[x], mul(s[x], 3)]));
        let td0: [u32; 256] = std::array::from_fn(|x| {
            word([
                mul(si[x], 14),
                mul(si[x], 9),
                mul(si[x], 13),
                mul(si[x], 11),
            ])
        });
        // table (4c + 5r) % 16 is Te_r when encrypting, (4c + 13r) % 16 is Td_r when decrypting
        let mut te = vec![[0u32; 256]; 16];
        let mut td = vec![[0u32; 256]; 16];
        for c in 0..4 {
            for r in 0..4 {
                te[(4 * c + 5 * r) % 16] = te0.map(|v| v.rotate_right(8 * r as u32));
                td[(4 * c + 13 * r) % 16] = td0.map(|v| v.rotate_right(8 * r as u32));
            }
        }
        let enc_key = Key {
            magic: 0,
            rk: w,
            fin: (0..16)
                .map(|i| std::array::from_fn(|x| s[x] ^ byte(w[56 + i / 4], i % 4)))
                .collect(),
        };
        // the equivalent inverse cipher: round keys reversed, InvMixColumns on the middle ones
        let imc = |v: u32| {
            let b = v.to_be_bytes();
            word(std::array::from_fn(|r| {
                mul(b[r], 14)
                    ^ mul(b[(r + 1) % 4], 11)
                    ^ mul(b[(r + 2) % 4], 13)
                    ^ mul(b[(r + 3) % 4], 9)
            }))
        };
        let mut dk = [0u32; 60];
        for round in 0..15 {
            for c in 0..4 {
                let v = w[4 * (14 - round) + c];
                dk[4 * round + c] = if round == 0 || round == 14 { v } else { imc(v) };
            }
        }
        let dec_key = Key {
            magic: 0,
            rk: dk,
            fin: (0..16)
                .map(|i| std::array::from_fn(|x| si[x] ^ byte(w[i / 4], i % 4)))
                .collect(),
        };
        (
            TableSet { inb: ident, t: td },
            dec_key,
            TableSet { inb: ident, t: te },
            enc_key,
        )
    }

    #[test]
    fn tables_compute_aes_256_like_a_reference() {
        use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
        let mut seed = 0x1234_5678_9ABC_DEF1u64;
        let mut rnd = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        };
        let key: [u8; 32] = std::array::from_fn(|_| rnd());
        let reference = aes::Aes256::new(&key.into());
        let (dt, dk, et, ek) = whitebox(&key);
        // CBC decryption against the reference
        let iv: [u8; 16] = std::array::from_fn(|_| rnd());
        let plain: Vec<u8> = (0..64).map(|_| rnd()).collect();
        let mut cipher = Vec::new();
        let mut prev = iv;
        for block in plain.chunks(16) {
            let mut b: [u8; 16] = std::array::from_fn(|i| block[i] ^ prev[i]);
            reference.encrypt_block((&mut b).into());
            cipher.extend_from_slice(&b);
            prev = b;
        }
        let mut d = cipher.clone();
        cbc_decrypt(&dt, &dk, &iv, &mut d);
        assert_eq!(d, plain);
        // a single block the reference decrypts
        let mut one: [u8; 16] = cipher[..16].try_into().unwrap();
        reference.decrypt_block((&mut one).into());
        assert_eq!(
            one.iter().zip(&iv).map(|(a, b)| a ^ b).collect::<Vec<_>>(),
            plain[..16]
        );
        // CTR over stripes: the keystream is the reference's encryption of IV + block number
        let data: Vec<u8> = (0..0x3000).map(|_| rnd()).collect();
        let mut x = data.clone();
        ctr_stripes(&et, &ek, &iv, &mut x, [0x400, 0x400, 0x1000, 0x200]);
        let mut expect = data.clone();
        for (a, b) in stripes(data.len() as u64, 0x400, 0x400, 0x1000, 0x200) {
            for p in a..b {
                let mut ks = (u128::from_be_bytes(iv).wrapping_add((p / 16) as u128)).to_be_bytes();
                reference.encrypt_block((&mut ks).into());
                expect[p as usize] ^= ks[(p % 16) as usize];
            }
        }
        assert_eq!(x, expect);
    }

    #[test]
    fn stripes_cover_head_then_every_period() {
        // the common descriptor: 0x400 head, then 0x400 of every 0x2000
        assert_eq!(
            stripes(0x5000, 0x400, 0x400, 0x1C00, 0),
            [
                (0, 0x400),
                (0x400, 0x800),
                (0x2400, 0x2800),
                (0x4400, 0x4800)
            ]
        );
        // appdata0's: everything, in 0x1000 steps
        assert_eq!(
            stripes(0x1270, 0, 0x1000, 0, 0),
            [(0, 0x1000), (0x1000, 0x1270)]
        );
        assert_eq!(stripes(0x100, 0x400, 0x400, 0x1C00, 0), [(0, 0x100)]);
        // a tail: the stripes stop where it starts
        assert_eq!(
            stripes(0x40000, 0x1000, 0x1000, 0x31000, 0x1000),
            [
                (0, 0x1000),
                (0x1000, 0x2000),
                (0x33000, 0x34000),
                (0x3F000, 0x40000)
            ]
        );
        assert_eq!(
            stripes(0x800, 0x400, 0x400, 0x1C00, 0x1000),
            [(0, 0x400), (0x400, 0x800)]
        );
    }
}
