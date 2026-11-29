# Candidate verification handoff

This retained handoff describes R0.1. Current work continues in the
[R0.2 report](R02_REPORT.md) and [R0.2 architecture contract](ARCHITECTURE_R02.md).

**Project:** PhiKernel Native. **Candidate:** native-r0.1.
**Verification scope:** non-destructive source/build/VM checks; no physical install.

## Authority

The [controlling mission](OPERATION_INDEPENDENCE_NATIVE.md),
[freeze receipt](FREEZE_RECEIPT.json) and current operator steering govern the
candidate. No material architecture amendment was made. Final merge, release,
hardware testing and risk acceptance remain human-owned.

## Artifacts

| Artifact | Role | Identity/hash source | Location |
| --- | --- | --- | --- |
| Untouched baseline | Existing constitutional runtime | `b877706a18aa0470f6dbb38f00c163a02915b75f` | Git history |
| Controlling specification | Full retained mission | `8d6add97ff548f6b63d78b20891f0a2b4be12f561fb199a519e0d98743eb4ffe` | `docs/native/OPERATION_INDEPENDENCE_NATIVE.md` |
| Native source | Original implementation | Exact checkout and `build.json` native file inventory | `native/` |
| EFI + FAT image | Candidate research artifact | `build.json` SHA-256 fields | CI artifact or fresh `native/out/acceptance/normal/` |
| Build-input SBOM/notices | Dependency receipt | Component hashes, preserved Rust notices | `sbom.json`, `licenses/` beside image |
| Raw execution evidence | VM proof / failures | `execution.json` and serial hashes | Five `*-run` directories |
| Permanent VM snapshot | Retained parent-commit proof | Exact tested commit and file hashes in `ledger.json` | `evidence/native/r0.1/` |
| Suite/admission/observation | Local evidence and public contract | Exact source/image/commit binding; authority NONE | CI artifact or fresh suite directory |

## Coverage and receipts

[PROGRESS.md](PROGRESS.md) is the requirement register; N01, bounded N02/N03 and
C01/X01–X03 are in scope. N04–N09 remain deferred behind their native dependencies.
Commands, build environment, local-check results and limitations are described in
[MISSION_REPORT.md](MISSION_REPORT.md), [ARCHITECTURE.md](ARCHITECTURE.md) and
[native/README.md](../../native/README.md). Dynamic per-commit receipts remain
with the CI artifact rather than a self-referential hardcoded publication SHA.

## Declared limitations

Host tests contain clearly labeled format/contract fixtures. The acceptance suite
uses actual QEMU processes, not mock boot logs. QEMU is emulation, not physical
hardware. No syscall/driver/desktop stub is presented as an implementation.
User isolation, storage, scheduler, drivers, applications and models are absent.
External ecosystem services are source-reviewed, not native-integrated. Defense
Factory is excluded by the operator. See the mission report for inherited GDT/
stack, SIMD, DMA/IOMMU, unsigned image and hostile-producer limits.

## Requested proving objectives

1. Rebuild the exact source in two target directories and check all hashes.
2. Run the VM suite, inspect raw CPU faults/APIC ticks, and preserve a deliberately
   corrupted/incorrect-identity failure without altering original receipts.
3. Review the unsafe firmware/page-table/interrupt ABI boundaries against actual
   machine state; attempt unexpected-fault and recovery-site substitutions.
4. Confirm the Python regression suite and public-only authority-NONE export.
5. Keep all phase/hardware/release claims within the measured limits.

Candidate prepared for independent proving-ground verification. The implementer
claims no independent verification or release approval. Release authority remains
with the human operator.
