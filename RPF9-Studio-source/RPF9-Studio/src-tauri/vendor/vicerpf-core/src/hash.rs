//! The two hashes an RPF9 entry is named by, both of the lowercase name without its type's extension
//! (see docs/FORMAT.md, "Names"): column 0x73BCB72DCE74F11F holds the low 64 bits of MurmurHash3
//! x64_128 (seed 0), column 0xB7076B6245D35FB5 the 32-bit Jenkins one-at-a-time hash ("joaat").

/// Low 64 bits of MurmurHash3 x64_128, seed 0, of `s` lowercased.
pub fn name64(s: &str) -> u64 {
    murmur3_lo(s.to_ascii_lowercase().as_bytes())
}

/// Jenkins one-at-a-time of `s` lowercased.
pub fn joaat(s: &str) -> u32 {
    let mut h: u32 = 0;
    for &c in s.as_bytes() {
        h = h.wrapping_add(c.to_ascii_lowercase() as u32);
        h = h.wrapping_add(h << 10);
        h ^= h >> 6;
    }
    h = h.wrapping_add(h << 3);
    h ^= h >> 11;
    h.wrapping_add(h << 15)
}

fn fmix(mut k: u64) -> u64 {
    k ^= k >> 33;
    k = k.wrapping_mul(0xff51_afd7_ed55_8ccd);
    k ^= k >> 33;
    k = k.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    k ^ (k >> 33)
}

pub fn murmur3_lo(data: &[u8]) -> u64 {
    const C1: u64 = 0x87c3_7b91_1142_53d5;
    const C2: u64 = 0x4cf5_ad43_2745_937f;
    let (mut h1, mut h2) = (0u64, 0u64);
    let blocks = data.len() / 16;
    for i in 0..blocks {
        let k1 = u64::from_le_bytes(data[i * 16..i * 16 + 8].try_into().unwrap());
        let k2 = u64::from_le_bytes(data[i * 16 + 8..i * 16 + 16].try_into().unwrap());
        h1 ^= k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
        h1 = h1
            .rotate_left(27)
            .wrapping_add(h2)
            .wrapping_mul(5)
            .wrapping_add(0x52dc_e729);
        h2 ^= k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
        h2 = h2
            .rotate_left(31)
            .wrapping_add(h1)
            .wrapping_mul(5)
            .wrapping_add(0x3849_5ab5);
    }
    let tail = &data[blocks * 16..];
    let (mut k1, mut k2) = (0u64, 0u64);
    for (i, &b) in tail.iter().enumerate() {
        if i < 8 {
            k1 |= (b as u64) << (8 * i)
        } else {
            k2 |= (b as u64) << (8 * (i - 8))
        }
    }
    if tail.len() > 8 {
        h2 ^= k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
    }
    if !tail.is_empty() {
        h1 ^= k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
    }
    let len = data.len() as u64;
    h1 ^= len;
    h2 ^= len;
    h1 = h1.wrapping_add(h2);
    h2 = h2.wrapping_add(h1);
    h1 = fmix(h1);
    h2 = fmix(h2);
    h1.wrapping_add(h2)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_match_the_archive_columns() {
        // common.rpf names its version file b25191f9e85dfda4; data.rpf's fence table f7562fd28c4d73ae / 2625b9cf
        assert_eq!(name64("data/version.txt"), 0xb251_91f9_e85d_fda4);
        assert_eq!(name64("data/fencePosingValues"), 0xf756_2fd2_8c4d_73ae);
        assert_eq!(joaat("data/fenceposingvalues"), 0x2625_b9cf);
        assert_eq!(joaat("data/ui/loose/map/data/gps"), 0xf4e6_a8b0);
        assert_eq!(
            name64("persistent_assets/busy_spinner"),
            0x96dc_f0ed_eacf_2eca
        ); // 16-byte block + 14 tail
        assert_eq!(
            name64("data/ui/loose/map/data/map_interiors_attr"),
            0x2e55_b324_23e4_2a7f
        ); // 2 blocks + 9 tail
        assert_eq!(name64(""), 0);
    }
}
