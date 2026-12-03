//! Scoped single-use execution-request rehearsal. Not an executable loader.
//! State must have one trusted owner per boot; caller supplies fresh authority,
//! trusted clock, actor identity and independently provisioned signing keys.
#![forbid(unsafe_code)]

use crate::{fs::hash, image_manifest::DEVELOPMENT_ROOT, vibe_review};
use ed25519_dalek::{Signature, VerifyingKey};

pub const BODY_BYTES: usize = 264;
pub const WIRE_BYTES: usize = BODY_BYTES + 64;
pub const DOMAIN: &[u8; 16] = b"PHI-VIBE-LEASE1\0";
pub const REQUEST_ONLY: u32 = 1;
pub const MAX_LEASE_SECONDS: u64 = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Shape, Scope, Key, Signature, Freshness, Binding, Replay, Exhausted,
    Review(vibe_review::Error),
}

fn u64_at(raw: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(raw[offset..offset+8].try_into().unwrap())
}
fn digest_at(raw: &[u8], index: usize) -> [u8;32] {
    let start = 40 + index * 32;
    raw[start..start+32].try_into().unwrap()
}

/// All fields supplied by the trusted consumer, never taken from the lease.
pub struct RequestContext<'a> {
    pub actor: &'a [u8;32],
    pub expected_review: &'a vibe_review::ExpectedReview,
    pub evidence_key: &'a [u8;32],
    pub lease_key: &'a [u8;32],
    pub now: u64,
}

pub struct ReviewInputs<'a> {
    pub wire: &'a [u8],
    pub source: &'a [u8],
    pub contract: &'a [u8],
    pub artifact: &'a [u8],
}

/// Non-cloneable in-memory rehearsal state. Reinitialization with the same
/// boot identifier is prohibited by the trusted host contract, not enforced
/// across instances or power loss by this library.
pub struct RequestLedger {
    boot: [u8;32],
    next_sequence: u64,
    last_time: u64,
}

/// Receipt of consumption, never a capability or permission grant.
#[derive(Debug, PartialEq, Eq)]
pub struct ConsumedRequest {
    pub lease_sha256: [u8;32],
    pub review_receipt: [u8;32],
    pub sequence: u64,
    pub consumed_at: u64,
}
impl ConsumedRequest {
    pub const fn rights(&self) -> u64 { 0 }
    pub const fn execution_authority(&self) -> bool { false }
}

impl RequestLedger {
    pub fn new(boot: [u8;32], initial_time: u64) -> Result<Self, Error> {
        if boot == [0;32] || initial_time == 0 {
            return Err(Error::Binding);
        }
        Ok(Self { boot, next_sequence: 1, last_time: initial_time })
    }

    pub const fn next_sequence(&self) -> u64 { self.next_sequence }

    /// Consume one exact signed request in the current in-memory boot session.
    /// Re-authenticate the full review before advancing state. No image is
    /// mapped, compiled, launched, installed or admitted by this function.
    pub fn consume(
        &mut self, raw: &[u8], review: &ReviewInputs<'_>, ctx: &RequestContext<'_>,
    ) -> Result<ConsumedRequest, Error> {
        if raw.len() != WIRE_BYTES || raw[..8] != *b"PHIVLS01"
            || raw[8..12] != 1u32.to_le_bytes() {
            return Err(Error::Shape);
        }
        if raw[12..16] != REQUEST_ONLY.to_le_bytes() {
            return Err(Error::Scope);
        }
        if ctx.lease_key == ctx.evidence_key || ctx.lease_key == &DEVELOPMENT_ROOT
            || ctx.lease_key == &[0;32] {
            return Err(Error::Key);
        }
        let issued = u64_at(raw, 16);
        let expires = u64_at(raw, 24);
        let sequence = u64_at(raw, 32);
        if issued == 0 || expires <= issued || expires-issued > MAX_LEASE_SECONDS
            || ctx.now < issued || ctx.now >= expires || ctx.now < self.last_time {
            return Err(Error::Freshness);
        }
        if sequence != self.next_sequence {
            return Err(Error::Replay);
        }
        let next = sequence.checked_add(1).ok_or(Error::Exhausted)?;
        if ctx.actor == &[0;32] || digest_at(raw, 0) != self.boot
            || digest_at(raw, 1) != *ctx.actor
            || digest_at(raw, 2) != ctx.expected_review.receipt
            || digest_at(raw, 3) != ctx.expected_review.current_epoch
            || digest_at(raw, 4) != ctx.expected_review.policy {
            return Err(Error::Binding);
        }
        let key = VerifyingKey::from_bytes(ctx.lease_key).map_err(|_| Error::Key)?;
        let sig = Signature::from_slice(&raw[BODY_BYTES..]).map_err(|_| Error::Signature)?;
        let mut message = [0; 16+BODY_BYTES];
        message[..16].copy_from_slice(DOMAIN);
        message[16..].copy_from_slice(&raw[..BODY_BYTES]);
        key.verify_strict(&message, &sig).map_err(|_| Error::Signature)?;

        let observation = vibe_review::authenticate_review(
            review.wire, review.source, review.contract, review.artifact,
            ctx.evidence_key, ctx.expected_review, ctx.now,
        ).map_err(Error::Review)?;
        if issued < observation.evaluated_at || expires > observation.expires_at {
            return Err(Error::Freshness);
        }
        if digest_at(raw, 5) != hash(review.artifact)
            || digest_at(raw, 6) != hash(review.wire) {
            return Err(Error::Binding);
        }
        // State mutation only after every validation succeeds. There is no
        // dispatch following this transition; it records request consumption.
        self.next_sequence = next;
        self.last_time = ctx.now;
        Ok(ConsumedRequest {
            lease_sha256: hash(raw), review_receipt: observation.receipt,
            sequence, consumed_at: ctx.now,
        })
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    const SOURCE: &[u8] = b"reviewed source";
    const CONTRACT: &[u8] = b"reviewed contract";
    const ARTIFACT: &[u8] = b"reviewed artifact";
    const BOOT: [u8;32] = [11;32];
    const ACTOR: [u8;32] = [12;32];
    const EXPECTED: vibe_review::ExpectedReview = vibe_review::ExpectedReview {
        receipt: [7;32], current_epoch: [6;32], policy: [5;32],
    };
    fn sign(raw: &mut [u8], domain: &[u8;16], seed: u8) {
        let n = raw.len()-64;
        let mut msg = std::vec::Vec::from(domain.as_slice());
        msg.extend_from_slice(&raw[..n]);
        raw[n..].copy_from_slice(&SigningKey::from_bytes(&[seed;32]).sign(&msg).to_bytes());
    }
    fn review() -> [u8; vibe_review::WIRE_BYTES] {
        let mut raw = [0; vibe_review::WIRE_BYTES];
        raw[..8].copy_from_slice(b"PHIVREV1");
        raw[8..12].copy_from_slice(&1u32.to_le_bytes());
        raw[16..24].copy_from_slice(&1000u64.to_le_bytes());
        raw[24..32].copy_from_slice(&1300u64.to_le_bytes());
        for (i,d) in [hash(SOURCE),hash(CONTRACT),hash(ARTIFACT),
            [3;32],[4;32],EXPECTED.policy,EXPECTED.current_epoch,EXPECTED.receipt,[8;32]
        ].iter().enumerate() {
            raw[32+i*32..64+i*32].copy_from_slice(d);
        }
        sign(&mut raw, vibe_review::DOMAIN, 42);
        raw
    }
    fn lease(review: &[u8], sequence: u64, boot: [u8;32]) -> [u8;WIRE_BYTES] {
        let mut raw = [0;WIRE_BYTES];
        raw[..8].copy_from_slice(b"PHIVLS01");
        raw[8..12].copy_from_slice(&1u32.to_le_bytes());
        raw[12..16].copy_from_slice(&REQUEST_ONLY.to_le_bytes());
        raw[16..24].copy_from_slice(&1001u64.to_le_bytes());
        raw[24..32].copy_from_slice(&1031u64.to_le_bytes());
        raw[32..40].copy_from_slice(&sequence.to_le_bytes());
        for (i,d) in [boot,ACTOR,EXPECTED.receipt,EXPECTED.current_epoch,
            EXPECTED.policy,hash(ARTIFACT),hash(review)].iter().enumerate() {
            raw[40+i*32..72+i*32].copy_from_slice(d);
        }
        sign(&mut raw, DOMAIN, 43);
        raw
    }
    fn attempt(ledger: &mut RequestLedger, raw: &[u8], review: &[u8],
               actor: &[u8;32], expected: &vibe_review::ExpectedReview,
               now: u64, lease_seed: u8) -> Result<ConsumedRequest,Error> {
        let evidence_key = SigningKey::from_bytes(&[42;32]).verifying_key().to_bytes();
        let lease_key = SigningKey::from_bytes(&[lease_seed;32]).verifying_key().to_bytes();
        ledger.consume(raw, &ReviewInputs {wire:review,source:SOURCE,contract:CONTRACT,artifact:ARTIFACT},
            &RequestContext {actor,expected_review:expected,evidence_key:&evidence_key,lease_key:&lease_key,now})
    }

    #[test]
    fn consumes_exactly_once_without_execution_rights() {
        let review = review();
        let raw = lease(&review,1,BOOT);
        let mut ledger = RequestLedger::new(BOOT,1000).unwrap();
        let receipt = attempt(&mut ledger,&raw,&review,&ACTOR,&EXPECTED,1002,43).unwrap();
        assert_eq!(receipt.sequence,1);
        assert_eq!(receipt.rights(),0);
        assert!(!receipt.execution_authority());
        assert_eq!(ledger.next_sequence(),2);
        assert_eq!(attempt(&mut ledger,&raw,&review,&ACTOR,&EXPECTED,1002,43),Err(Error::Replay));
        let next = lease(&review,2,BOOT);
        assert!(attempt(&mut ledger,&next,&review,&ACTOR,&EXPECTED,1003,43).is_ok());
        assert_eq!(ledger.next_sequence(),3);
    }

    #[test]
    fn rejects_boot_actor_epoch_policy_sequence_and_expiry_without_consumption() {
        let review = review();
        let raw = lease(&review,1,BOOT);
        let mut ledger = RequestLedger::new(BOOT,1000).unwrap();
        for expected in [
            vibe_review::ExpectedReview {current_epoch:[99;32],..EXPECTED},
            vibe_review::ExpectedReview {policy:[99;32],..EXPECTED},
            vibe_review::ExpectedReview {receipt:[99;32],..EXPECTED},
        ] {
            assert_eq!(attempt(&mut ledger,&raw,&review,&ACTOR,&expected,1002,43),Err(Error::Binding));
        }
        assert_eq!(attempt(&mut ledger,&raw,&review,&[99;32],&EXPECTED,1002,43),Err(Error::Binding));
        assert_eq!(attempt(&mut ledger,&lease(&review,1,[99;32]),&review,&ACTOR,&EXPECTED,1002,43),Err(Error::Binding));
        assert_eq!(attempt(&mut ledger,&lease(&review,2,BOOT),&review,&ACTOR,&EXPECTED,1002,43),Err(Error::Replay));
        for now in [1000,1031,u64::MAX] {
            assert_eq!(attempt(&mut ledger,&raw,&review,&ACTOR,&EXPECTED,now,43),Err(Error::Freshness));
        }
        assert_eq!(ledger.next_sequence(),1);
        assert!(attempt(&mut ledger,&raw,&review,&ACTOR,&EXPECTED,1005,43).is_ok());
        let next = lease(&review,2,BOOT);
        assert_eq!(attempt(&mut ledger,&next,&review,&ACTOR,&EXPECTED,1004,43),Err(Error::Freshness));
        assert_eq!(ledger.next_sequence(),2);
    }

    #[test]
    fn rejects_signed_wrong_scope_bad_domain_keys_and_tampered_review() {
        let review = review();
        let raw = lease(&review,1,BOOT);
        let mut ledger = RequestLedger::new(BOOT,1000).unwrap();
        let mut bad = raw;
        bad[12] = 2;
        sign(&mut bad,DOMAIN,43);
        assert_eq!(attempt(&mut ledger,&bad,&review,&ACTOR,&EXPECTED,1002,43),Err(Error::Scope));
        let mut bad = raw;
        sign(&mut bad,vibe_review::DOMAIN,43);
        assert_eq!(attempt(&mut ledger,&bad,&review,&ACTOR,&EXPECTED,1002,43),Err(Error::Signature));
        assert_eq!(attempt(&mut ledger,&raw,&review,&ACTOR,&EXPECTED,1002,42),Err(Error::Key));
        assert_eq!(attempt(&mut ledger,&raw,&review,&ACTOR,&EXPECTED,1002,44),Err(Error::Signature));
        let mut modified = review;
        modified[vibe_review::WIRE_BYTES-1] ^= 1;
        assert_eq!(attempt(&mut ledger,&raw,&modified,&ACTOR,&EXPECTED,1002,43),
            Err(Error::Review(vibe_review::Error::Signature)));
        let mut bad = raw;
        bad[40+5*32] ^= 1;
        sign(&mut bad,DOMAIN,43);
        assert_eq!(attempt(&mut ledger,&bad,&review,&ACTOR,&EXPECTED,1002,43),Err(Error::Binding));
        assert_eq!(ledger.next_sequence(),1);
    }

    #[test]
    #[ignore = "requires pinned real producer witness"]
    fn pinned_phios_vibe_request_lease() {
        let root = std::path::PathBuf::from(std::env::var("PHIKERNEL_VIBE_WITNESS_DIR").unwrap());
        let read = |name: &str| std::fs::read(root.join(name)).unwrap();
        let wire = read("review.bin");
        let source = read("project/intent.vibe");
        let contract = read("contract.txt");
        let artifact = read("project/src/lib.rs");
        let raw = read("lease.bin");
        let evidence_key = read("evidence.pub").try_into().unwrap();
        let lease_key = read("lease.pub").try_into().unwrap();
        let boot = read("boot.bin").try_into().unwrap();
        let actor = read("actor.bin").try_into().unwrap();
        let now = u64::from_le_bytes(read("time.bin").try_into().unwrap());
        let expected = vibe_review::ExpectedReview {
            receipt: read("receipt.sha256").try_into().unwrap(),
            current_epoch: read("epoch.sha256").try_into().unwrap(),
            policy: read("policy.sha256").try_into().unwrap(),
        };
        let inputs = ReviewInputs { wire:&wire,source:&source,contract:&contract,artifact:&artifact };
        let ctx = RequestContext { actor:&actor,expected_review:&expected,evidence_key:&evidence_key,lease_key:&lease_key,now };
        let mut ledger = RequestLedger::new(boot,now).unwrap();
        let receipt = ledger.consume(&raw,&inputs,&ctx).unwrap();
        assert_eq!(receipt.rights(),0);
        assert!(!receipt.execution_authority());
        assert_eq!(ledger.consume(&raw,&inputs,&ctx),Err(Error::Replay));
        let mut other = RequestLedger::new([99;32],now).unwrap();
        assert_eq!(other.consume(&raw,&inputs,&ctx),Err(Error::Binding));
    }
}
