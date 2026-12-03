//! R0.5c candidate evidence boundary. No loader, syscall, grant or lease.
//! A distinct trusted evidence key authenticates a bounded observation only.
#![forbid(unsafe_code)]

use crate::fs::hash;
use ed25519_dalek::{Signature, VerifyingKey};

pub const BODY_BYTES: usize = 320;
pub const WIRE_BYTES: usize = BODY_BYTES + 64;
pub const MAX_EVIDENCE_BYTES: usize = 64 * 1024;
pub const DOMAIN: &[u8; 16] = b"PHI-VIBE-REV-V1\0";
const MAX_AGE_SECONDS: u64 = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Shape,
    Policy,
    Key,
    Signature,
    Freshness,
    Binding,
    Evidence,
}

/// These values must come from trusted host state, not from the candidate wire.
#[derive(Clone, Copy, Debug)]
pub struct ExpectedReview {
    pub receipt: [u8; 32],
    pub current_epoch: [u8; 32],
    pub policy: [u8; 32],
}

/// An authenticated observation, deliberately not convertible to a native
/// image manifest or a capability. Repeated review is non-effectful.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReviewObservation {
    pub receipt: [u8; 32],
    pub approval: [u8; 32],
    pub review_receipt: [u8; 32],
    pub approved_epoch: [u8; 32],
    pub current_epoch: [u8; 32],
    pub evaluated_at: u64,
    pub expires_at: u64,
}

impl ReviewObservation {
    pub const fn rights(&self) -> u64 { 0 }
    pub const fn execution_authority(&self) -> bool { false }
}

fn digest_at(raw: &[u8], index: usize) -> [u8; 32] {
    let start = 32 + index * 32;
    raw[start..start + 32].try_into().unwrap()
}
fn u64_at(raw: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(raw[offset..offset + 8].try_into().unwrap())
}

/// Verify exact evidence bytes, signature, policy/epoch/receipt and time.
/// The key, expected bindings and time are trusted caller inputs. This does
/// not prove the source semantics or authenticate a publisher/build chain.
pub fn authenticate_review(
    raw: &[u8],
    source: &[u8],
    contract: &[u8],
    artifact: &[u8],
    evidence_key: &[u8; 32],
    expected: &ExpectedReview,
    now_unix_seconds: u64,
) -> Result<ReviewObservation, Error> {
    if raw.len() != WIRE_BYTES
        || raw[..8] != *b"PHIVREV1"
        || raw[8..12] != 1u32.to_le_bytes()
    {
        return Err(Error::Shape);
    }
    // Reserved authority/flags must remain zero even with a valid signature.
    if raw[12..16] != [0; 4] {
        return Err(Error::Policy);
    }
    let evaluated_at = u64_at(raw, 16);
    let expires_at = u64_at(raw, 24);
    if evaluated_at == 0 || expires_at <= evaluated_at
        || expires_at - evaluated_at > MAX_AGE_SECONDS
        || now_unix_seconds < evaluated_at || now_unix_seconds >= expires_at
    {
        return Err(Error::Freshness);
    }
    if [source, contract, artifact].iter().any(|data| {
        data.is_empty() || data.len() > MAX_EVIDENCE_BYTES
    }) {
        return Err(Error::Evidence);
    }
    // The development image-signing key must not be used as an evidence key.
    if evidence_key == &crate::image_manifest::DEVELOPMENT_ROOT {
        return Err(Error::Key);
    }
    let key = VerifyingKey::from_bytes(evidence_key).map_err(|_| Error::Key)?;
    let signature = Signature::from_slice(&raw[BODY_BYTES..]).map_err(|_| Error::Signature)?;
    let mut message = [0; 16 + BODY_BYTES];
    message[..16].copy_from_slice(DOMAIN);
    message[16..].copy_from_slice(&raw[..BODY_BYTES]);
    key.verify_strict(&message, &signature).map_err(|_| Error::Signature)?;

    if (0..9).any(|i| digest_at(raw, i) == [0; 32]) {
        return Err(Error::Binding);
    }
    if digest_at(raw, 5) != expected.policy
        || digest_at(raw, 6) != expected.current_epoch
        || digest_at(raw, 7) != expected.receipt
    {
        return Err(Error::Binding);
    }
    if digest_at(raw, 0) != hash(source)
        || digest_at(raw, 1) != hash(contract)
        || digest_at(raw, 2) != hash(artifact)
    {
        return Err(Error::Evidence);
    }
    Ok(ReviewObservation {
        receipt: digest_at(raw, 7),
        approval: digest_at(raw, 3),
        review_receipt: digest_at(raw, 4),
        approved_epoch: digest_at(raw, 8),
        current_epoch: digest_at(raw, 6),
        evaluated_at,
        expires_at,
    })
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    const SOURCE: &[u8] = b"source fixture";
    const CONTRACT: &[u8] = b"contract fixture";
    const ARTIFACT: &[u8] = b"artifact fixture";
    const EXPECTED: ExpectedReview = ExpectedReview {
        receipt: [7; 32], current_epoch: [6; 32], policy: [5; 32],
    };

    fn seal(raw: &mut [u8; WIRE_BYTES], domain: &[u8; 16]) {
        let mut message = [0; 16 + BODY_BYTES];
        message[..16].copy_from_slice(domain);
        message[16..].copy_from_slice(&raw[..BODY_BYTES]);
        raw[BODY_BYTES..].copy_from_slice(&SigningKey::from_bytes(&[42; 32]).sign(&message).to_bytes());
    }
    fn fixture() -> [u8; WIRE_BYTES] {
        let mut raw = [0; WIRE_BYTES];
        raw[..8].copy_from_slice(b"PHIVREV1");
        raw[8..12].copy_from_slice(&1u32.to_le_bytes());
        raw[16..24].copy_from_slice(&1000u64.to_le_bytes());
        raw[24..32].copy_from_slice(&1300u64.to_le_bytes());
        for (i, digest) in [
            hash(SOURCE), hash(CONTRACT), hash(ARTIFACT),
            [3; 32], [4; 32], [5; 32], [6; 32], [7; 32], [8; 32],
        ].iter().enumerate() {
            raw[32+i*32..64+i*32].copy_from_slice(digest);
        }
        seal(&mut raw, DOMAIN);
        raw
    }
    fn verify(raw: &[u8], now: u64, expected: &ExpectedReview) -> Result<ReviewObservation, Error> {
        let key = SigningKey::from_bytes(&[42; 32]).verifying_key().to_bytes();
        authenticate_review(raw, SOURCE, CONTRACT, ARTIFACT, &key, expected, now)
    }

    #[test]
    fn authenticated_observation_is_not_execution() {
        let raw = fixture();
        let result = verify(&raw, 1001, &EXPECTED).unwrap();
        assert_eq!(result.rights(), 0);
        assert!(!result.execution_authority());
        assert_eq!(result.receipt, EXPECTED.receipt);
        assert_eq!(verify(&raw, 1001, &EXPECTED), Ok(result));
        let key = SigningKey::from_bytes(&[42; 32]).verifying_key().to_bytes();
        assert!(crate::image_manifest::authenticate_header(&raw, &key).is_err());
    }

    #[test]
    fn rejects_signature_domain_key_shape_and_even_signed_authority_flags() {
        let good = fixture();
        let mut bad = good;
        bad[WIRE_BYTES-1] ^= 1;
        assert_eq!(verify(&bad, 1001, &EXPECTED), Err(Error::Signature));
        let mut bad = good;
        seal(&mut bad, b"PHI-IMAGE-V3\0\0\0\0");
        assert_eq!(verify(&bad, 1001, &EXPECTED), Err(Error::Signature));
        let mut bad = good;
        bad[12] = 1;
        seal(&mut bad, DOMAIN);
        assert_eq!(verify(&bad, 1001, &EXPECTED), Err(Error::Policy));
        assert_eq!(verify(&good[..WIRE_BYTES-1], 1001, &EXPECTED), Err(Error::Shape));
        let wrong = SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes();
        assert_eq!(authenticate_review(&good, SOURCE, CONTRACT, ARTIFACT, &wrong, &EXPECTED, 1001), Err(Error::Signature));
        assert_eq!(authenticate_review(&good, SOURCE, CONTRACT, ARTIFACT, &crate::image_manifest::DEVELOPMENT_ROOT, &EXPECTED, 1001), Err(Error::Key));
    }

    #[test]
    fn rejects_changed_evidence_policy_epoch_receipt_and_time() {
        let good = fixture();
        for now in [999, 1300, u64::MAX] {
            assert_eq!(verify(&good, now, &EXPECTED), Err(Error::Freshness));
        }
        let mut bad = good;
        bad[24..32].copy_from_slice(&1301u64.to_le_bytes());
        seal(&mut bad, DOMAIN);
        assert_eq!(verify(&bad, 1001, &EXPECTED), Err(Error::Freshness));
        for expected in [
            ExpectedReview { current_epoch: [9; 32], ..EXPECTED },
            ExpectedReview { policy: [9; 32], ..EXPECTED },
            ExpectedReview { receipt: [9; 32], ..EXPECTED },
        ] {
            assert_eq!(verify(&good, 1001, &expected), Err(Error::Binding));
        }
        let key = SigningKey::from_bytes(&[42; 32]).verifying_key().to_bytes();
        for (s,c,a) in [(b"changed".as_slice(), CONTRACT, ARTIFACT),
                        (SOURCE, b"changed".as_slice(), ARTIFACT),
                        (SOURCE, CONTRACT, b"changed".as_slice())] {
            assert_eq!(authenticate_review(&good, s, c, a, &key, &EXPECTED, 1001), Err(Error::Evidence));
        }
    }

    #[test]
    #[ignore = "requires the real pinned cross-repository witness workflow"]
    fn pinned_phios_vibe_witness() {
        let root = std::path::PathBuf::from(std::env::var("PHIKERNEL_VIBE_WITNESS_DIR").expect("real producer witness required"));
        let read = |name: &str| std::fs::read(root.join(name)).unwrap();
        let raw = read("review.bin");
        let source = read("project/intent.vibe");
        let contract = read("contract.txt");
        let artifact = read("project/src/lib.rs");
        let key: [u8;32] = read("evidence.pub").try_into().unwrap();
        let expected = ExpectedReview {
            receipt: read("receipt.sha256").try_into().unwrap(),
            current_epoch: read("epoch.sha256").try_into().unwrap(),
            policy: read("policy.sha256").try_into().unwrap(),
        };
        let now = u64::from_le_bytes(read("time.bin").try_into().unwrap());
        let observation = authenticate_review(&raw, &source, &contract, &artifact, &key, &expected, now).unwrap();
        assert_eq!(observation.rights(), 0);
        assert!(!observation.execution_authority());
        let stale = ExpectedReview { current_epoch: [0;32], ..expected };
        assert_eq!(authenticate_review(&raw, &source, &contract, &artifact, &key, &stale, now), Err(Error::Binding));
        assert_eq!(authenticate_review(&raw, &source, &contract, &artifact, &key, &expected, observation.expires_at), Err(Error::Freshness));
    }
}
