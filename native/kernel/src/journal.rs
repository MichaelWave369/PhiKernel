//! Original bounded two-sector blob record. CRC detects corruption, not a
//! malicious writer. Recovered bytes never carry an executable capability.
pub const PAYLOAD: &[u8] = b"PhiKernel native continuity: data != authority";
const DATA_MAGIC: &[u8; 8] = b"PHIBLOB1";
const COMMIT_MAGIC: &[u8; 8] = b"PHICMT01";

pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in bytes {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb88320u32 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}
pub fn encode(generation: u64) -> ([u8; 512], [u8; 512]) {
    let mut data = [0u8; 512];
    let mut commit = [0u8; 512];
    data[..8].copy_from_slice(DATA_MAGIC);
    data[8..16].copy_from_slice(&generation.to_le_bytes());
    data[16..18].copy_from_slice(&(PAYLOAD.len() as u16).to_le_bytes());
    data[24..32].copy_from_slice(&100u64.to_le_bytes());
    data[32..42].copy_from_slice(b"continuity");
    data[64..64 + PAYLOAD.len()].copy_from_slice(PAYLOAD);
    let checksum = crc32(&data[..508]);
    data[508..].copy_from_slice(&checksum.to_le_bytes());
    commit[..8].copy_from_slice(COMMIT_MAGIC);
    commit[8..16].copy_from_slice(&generation.to_le_bytes());
    commit[16..20].copy_from_slice(&checksum.to_le_bytes());
    let checksum = crc32(&commit[..508]);
    commit[508..].copy_from_slice(&checksum.to_le_bytes());
    (data, commit)
}
pub fn decode(data: &[u8; 512], commit: &[u8; 512]) -> Option<u64> {
    if data[..8] != *DATA_MAGIC || commit[..8] != *COMMIT_MAGIC {
        return None;
    }
    let generation = u64::from_le_bytes(data[8..16].try_into().ok()?);
    if generation == 0 || data[8..16] != commit[8..16] {
        return None;
    }
    let (expected_data, expected_commit) = encode(generation);
    // The reference filesystem deliberately admits exactly one bounded original
    // data object. Other encodings/owners/authority fields fail closed.
    if *data != expected_data || *commit != expected_commit {
        return None;
    }
    Some(generation)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn journal_requires_matching_durable_commit_and_detects_corruption() {
        assert_eq!(crc32(b"123456789"), 0xcbf43926);
        let (first, c1) = encode(1);
        let (third, c3) = encode(3);
        assert_eq!(decode(&first, &c1), Some(1));
        assert_eq!(decode(&third, &c1), None); // data flushed, commit not written
        assert_eq!(decode(&third, &c3), Some(3));
        let mut corrupt = first;
        corrupt[70] ^= 1;
        assert_eq!(decode(&corrupt, &c1), None);
        let mut corrupt_commit = c1;
        corrupt_commit[511] ^= 1;
        assert_eq!(decode(&first, &corrupt_commit), None);
        assert_eq!(decode(&[0; 512], &[0; 512]), None);
    }
}
