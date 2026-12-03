# Operation Vibe Native R0.5c: native evidence boundary

Pinned merged producer references:

- Vibe R0.4: `b5a0829b5eb13f342be4c8bfeb4d72213831c237`.
- PhiOS R0.5b: `883a97a1797ab05ccfda866a2872a9a548a5eca6`.

This is a no-std Rust review contract in the R0.3 library, not a new syscall,
loader or execution path. It authenticates an evidence observation with a
distinct Ed25519 evidence key supplied by trusted host state. Existing native
image authentication and permissions remain unchanged. The development image
root is explicitly rejected for review evidence.

## Fixed binary wire v1

384 bytes total, little endian. Bytes 0..8 magic PHIVREV1; 8..12 version 1;
12..16 zero flags (no rights); 16..24 evaluated-at Unix seconds; 24..32
exclusive expiry Unix seconds. Nine 32-byte SHA-256 digests follow, in order:
source, contract, Rust artifact, operator approval, native review receipt,
review policy, current authority epoch, authenticated review receipt, approved
authority epoch. Bytes 320..384 are an Ed25519 signature over the 16-byte
domain PHI-VIBE-REV-V1 followed by a NUL and the 320-byte body.

The caller supplies a trusted evidence public key, expected receipt, current
epoch and policy hashes, and current time. The verifier checks the signature,
exact three evidence inputs (each at most 64 KiB), bindings, zero flags and
a maximum 300-second remaining lifetime from evaluation. No authority is
derived from candidate-provided fields. Returned review observations have
zero rights and execution_authority false. Replay is read-only and never
creates a lease. Receipt revocation and trusted time/event sourcing are
host responsibilities; the module does not independently replay PhiOS events.

## Evidence and limits

The dedicated workflow checks out exact merged Vibe and PhiOS revisions,
exports actual shared-borrow source/contract/artifact, builds the real Rust
verifier, invokes PhiOS authenticated issuance and recheck, and creates a
test-only envelope with an ephemeral Ed25519 key. Native Rust host tests
check exact evidence, wrong key/domain, altered signature, signed authority
flags, expiry and stale bindings. The pinned producer witness is an explicit
ignored-by-default test required separately in the dedicated CI workflow.

The Python witness is a test fixture adapter, not a production trusted signer.
HMAC review is not publisher/build provenance, and this new signature is
not a source semantic proof or native runtime attestation. No kernel syscall
or guest execution is connected here; no QEMU witness is claimed for this
boundary. No executable loading, ledger write, new rights, or production
trust-root provisioning. Future integration must establish a separately
reviewed trusted signer, live revocation/time binding and a scoped,
single-use execution lease before considering any actual guest admission.
