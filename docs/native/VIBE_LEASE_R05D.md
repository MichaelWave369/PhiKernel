# Operation Vibe Native R0.5d: single-use execution-request rehearsal

This no-std library contract consumes a signed **request-only** lease. It is
not an executable admission lease and grants zero rights. Vibe currently emits
Rust source; there is no qualified kernel ELF, source-to-executable provenance
or production signer in this path. Neither the image loader nor syscall
dispatch changes.

## Wire

328 bytes, little endian: 8-byte PHIVLS01 magic, u32 version 1, u32 scope 1
(request only), u64 issue time, exclusive expiry, and next sequence. Seven
32-byte bindings follow: boot session, authenticated actor, authenticated
review receipt, current epoch, policy, Rust source artifact digest, entire
signed review wire digest. The last 64 bytes are an Ed25519 signature over the
16-byte domain PHI-VIBE-LEASE1 followed by NUL and the 264-byte body.

The lease signer must differ from the evidence signer and the development
image root. The trusted caller supplies both public keys, authenticated actor,
expected current receipt/epoch/policy and trusted time. The entire R0.5c
review is reauthenticated with exact original evidence on consumption.
A lease lasts at most 30 seconds and cannot outlive its review. An exclusive
mutable ledger accepts only the next sequence and advances only after every
check succeeds. Replayed, skipped-sequence, wrong-boot, wrong-actor, stale,
expired and modified requests are rejected. Receipt has zero execution rights.

## Boundaries

This is an in-memory rehearsal, not durable replay protection: a trusted
host must provide a fresh unpredictable boot ID and exactly one state owner,
serialize consumption, prevent rollback/recreation within a boot, and supply
fresh authority and clock. The module cannot enforce those assumptions across
instances, power loss, or caller compromise. No persistent counter, kernel
scheduler, execution dispatch, grant, image mapping, or guest witness added.
The CI adapter uses separate ephemeral evidence and lease keys, synthetic
boot/actor context and actual pinned Vibe and PhiOS review outputs. Existing
native CI remains unchanged. Next: actual deterministic kernel-target artifact
build and independently verified executable provenance, production signing
and kernel-owned durable anti-replay state before any scoped guest execution.
