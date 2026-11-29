# Preserved native R0.1 VM evidence

These are actual clean-source QEMU executions of published commit
`7c2fac55f3d1e76ee12072e4611262ffa8ecb1cb`, retained independently of expiring CI
artifacts. They are not generated format fixtures or physical-hardware evidence.

`ledger.json` binds the exact source, image/executable, serial, firmware, emulator
and package identities to five raw serial transcripts and their actual command
lines. `normal-build.json` retains the complete native source-file hash inventory,
Rust/Cargo versions, target and two-build result. The suite/admission/observation
and build-input SBOM are preserved beside them. Rust notices remain with matching
build/image artifacts and the pinned upstream toolchain distribution.

Normal, stale-key and cold-restart cases reach ready. Panic and unexpected-fault
cases intentionally terminate the VM with a deterministic error; their passing
test expectation is not a ready kernel or task-fault containment claim. Cold
restart uses a fresh VM/firmware-variable copy and does not prove persistence.
The eleven rejection cases are host validation checks over altered evidence or
artifact bytes; they are separate from actual CPU page faults.

Reproduce from the tested commit using `native/README.md`. Match the recorded
toolchain/link inputs and reference packages for binary reproduction. Each new
execution has a fresh nonce, so its raw serial hash should differ. Verify source
identity and expected events, not byte equality to an old nonce-bearing log.

No firmware, emulator, model weights or large image binary is vendored here.
Hashes/nonces provide consistency and invocation correlation, not authentication
of a hostile producer. The public observation remains authority NONE and grants
nothing. All hardware and release flags are false. Final PR-head CI may refer to
a later evidence-preservation commit; this snapshot always refers to the exact
tested parent above.
