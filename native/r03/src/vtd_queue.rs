//! Original bounded VT-d legacy 128-bit queued invalidation encoding.
//! A private single-producer ring; no user-space queue or status access.
pub const RING_BYTES: u64 = 4096;
pub const BATCH_BYTES: u64 = 64;
pub const QI_ERROR_MASK: u32 = (1 << 4) | (1 << 5) | (1 << 6);

/// Global context, IOTLB and interrupt-entry-cache invalidation, followed
/// by a fenced hardware status write. Request read/write drain only when
/// the corresponding capability is advertised.
pub fn batch(cap: u64, status: u64, token: u32) -> Option<[[u64; 2]; 4]> {
    if status == 0 || status & 3 != 0 || token == 0 {
        return None;
    }
    let drain = ((cap >> 55) & 1) << 7 | ((cap >> 54) & 1) << 6;
    Some([
        [0x11, 0],
        [0x12 | drain, 0],
        [0x04, 0],
        [0x65 | ((token as u64) << 32), status],
    ])
}
/// Synchronous batches are four descriptors and cannot cross a page.
pub fn next_tail(tail: u64) -> Option<u64> {
    if tail >= RING_BYTES || tail % BATCH_BYTES != 0 { return None; }
    Some((tail + BATCH_BYTES) % RING_BYTES)
}
pub fn completed(head: u64, tail: u64, observed: u32, expected: u32, faults: u32) -> bool {
    expected != 0 && head == tail && next_tail(tail).is_some()
        && observed == expected && faults & QI_ERROR_MASK == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_descriptors_and_capability_scoped_drain() {
        assert_eq!(batch(0, 0x2000, 7).unwrap(), [
            [0x11, 0], [0x12, 0], [4, 0], [0x0000000700000065, 0x2000],
        ]);
        assert_eq!(batch(1 << 55, 0x2000, 7).unwrap()[1][0], 0x92);
        assert_eq!(batch(1 << 54, 0x2000, 7).unwrap()[1][0], 0x52);
        assert_eq!(batch(3 << 54, 0x2000, 7).unwrap()[1][0], 0xd2);
        assert_eq!(batch(0, 0, 7), None);
        assert_eq!(batch(0, 0x2001, 7), None);
        assert_eq!(batch(0, 0x2000, 0), None);
    }
    #[test]
    fn bounded_ring_and_hardware_token_are_both_required() {
        let mut tail = 0;
        for _ in 0..64 { tail = next_tail(tail).unwrap(); }
        assert_eq!(tail, 0);
        assert_eq!(next_tail(4032), Some(0));
        assert_eq!(next_tail(4096), None);
        assert_eq!(next_tail(16), None);
        assert!(completed(64, 64, 1, 1, 0));
        assert!(completed(64, 64, 1, 1, 2)); // primary DMA fault is separate
        assert!(!completed(0, 64, 1, 1, 0));
        assert!(!completed(64, 64, 0, 1, 0));
        assert!(!completed(64, 64, 1, 2, 0));
        assert!(!completed(64, 64, 0, 0, 0));
        for bit in [4, 5, 6] {
            assert!(!completed(64, 64, 1, 1, 1 << bit));
        }
    }
}
