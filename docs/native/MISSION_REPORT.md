# Operation Independence: Native — R0.1 mission report

Historical milestone report, preserved with its original scope. Continue with
the [R0.2 report](R02_REPORT.md) and [current progress](PROGRESS.md).

The first native implementation exists and has executed original kernel code in
QEMU without a Linux guest. This report covers a bootstrap/protection milestone;
the complete OS remains under development. The controlling mission is preserved
verbatim and hashed in [the freeze receipt](FREEZE_RECEIPT.json).

## Recovered state and architecture

PhiKernel main at `b877706a18aa0470f6dbb38f00c163a02915b75f` contained the Python
constitutional runtime and no `native/` implementation or native branch work.
Issue [#33](https://github.com/MichaelWave369/PhiKernel/issues/33) was open with
no comments or implementation PR. PhiOS foundation
[PR #319](https://github.com/MichaelWave369/PhiOS/pull/319) was merged at
`9e281c80f4f6a4e22c630032c09afd5d7d8e07b6`; its Linux/native distinction and
normalized boundary are retained.

The full [source inventory](INTEGRATION_BOUNDARIES.md) records 15 checked-out
repositories (PhiKernel, PhiOS and 13 ecosystem projects), exact inspected heads,
actual interface candidates and unresolved names. No external runtime was ported
or silently substituted. The [architecture decision](ARCHITECTURE.md) explains
the original Rust direction, temporary bootstrap choices, unsafe boundaries,
third-party references and license inventory. No Linux/seL4 kernel source is
incorporated; weights and advisory systems do not control privileged mechanisms.

## What was implemented

- Original `no_std` x86_64 UEFI entry, COM1 serial, build identity, memory-map
  validation, correct bounded ExitBootServices retry and native entry.
- Deterministic FAT16 single-payload image, pinned Rust 1.91.1, locked zero-external-
  dependency Cargo workspace, two-build comparison and exact hash manifests.
- Bounded physical-frame ownership/generation bookkeeping and actual physical
  writes/readback/clearing, wrong-owner/stale/double-free/quota/exhaustion probes.
- Owned supervisor page tables, image W^X mappings, real CR3 translation switches,
  guard/RO/NX/null CPU faults, exact-site recovery and unexpected-fault panic.
- Owned IDT, CPU feature detection and eight real local xAPIC timer interrupts.
- Strict bounded evidence validation, duplicate JSON rejection, fresh nonce,
  preserved failure logs, cold restart and false-qualification rejection.
- Authority-free normalized observation schema/export, a nine-criterion technical
  contribution gate with duplicate fingerprints and mandatory human review, and
  the Legacy Hardware Preservation Registry's validated metadata.
- A build-input SBOM with exact Rust linkage-input hashes and preserved upstream
  notices; pinned Ubuntu 24.04 CI and artifact publication. Existing Python CI
  coverage remains intact, with its runner OS pinned as well.

## Evidence and validation

The untouched Python baseline passed **430 tests**. New checks comprise **four
Rust library tests**, **ten host test methods** (including multiple negative
subcases), **five actual VM runs** and **eleven execution/artifact rejection
cases**. Host fixtures are labeled and do not count as boot proof.

The five VMs test normal boot, stale map-key recovery, intentional Rust panic,
unexpected supervisor page fault and cold restart. Each mode is built twice in
separate target directories. Real logs contain the expected CPU fault errors
`0`, `3`, `17`, `0` and eight APIC ticks. A clean-commit suite and CI must be used
for promoted candidate evidence; earlier dirty-development receipts are exploratory.

Each `execution.json` retains the exact commit, native source-file hash inventory,
source/executable/image hashes, Rust/Cargo versions, QEMU binary/version/command,
firmware and ROM hashes, nonce, exit code, timeout/result, serial hash and parsed
events. Raw serial/stdout/stderr are preserved. The full build/VM commands and
reproduction instructions are in [native/README.md](../../native/README.md).
The [permanent R0.1 snapshot](../../evidence/native/r0.1/README.md) retains all five
raw serial transcripts and the clean published-parent ledger in Git, independent
of the 30-day CI artifact lifetime. It explicitly identifies its tested commit;
new PR-head CI receipts remain separately scoped to the newer source identity.

The draft PR's live exact-head checks and its `native-reference-<source SHA>`
artifact are authoritative for publication identity and CI results. Connected
writer publication can create a different commit SHA from the prepared local
commit; compare full tree hashes and record both identities in the PR report.
No successful CI, push or exact SHA is inferred from a locally passing build.

## Progress, limits and blockers

The [nine-phase matrix and requirement register](PROGRESS.md) distinguish complete
Phase 01 candidate work, partial Phase 02/03 probes and dependency-blocked Phases
04–09. The master [#34](https://github.com/MichaelWave369/PhiKernel/issues/34) links
the original #33 and phase issues #35–#42. Issue #33 remains open because its
broader R0 requirements also include real user/syscall isolation not supplied here.

The protection probes execute at CPL0. No ring-3 task, syscall boundary, general
heap, preemptive scheduler, persistent filesystem, isolated driver, network,
graphics, ELF/WASM runtime, desktop or local inference is implemented. The
four-GiB map and reserved firmware GDT/stack are temporary. A timer interrupt is
not concurrent independent scheduling. Firmware disk loading is not a native
block driver. Cold restart does not prove storage recovery or restored authority.

The guest contains no Linux kernel; the current development host is Linux and the
existing Python/PhiOS L-track still relies on host OS services. The C-track metadata
contract does not provide application compatibility. Current native compatibility
is the declared QEMU profile only. Physical CPUs, NVMe, USB, NICs, GPUs, the
operator's workstation and daily-driver readiness are unverified. Images are
unsigned research artifacts; Secure Boot, signed update/rollback and release
qualification remain blocked. No physical OS/disk/bootloader/firmware was modified.
The [hardware qualification procedure](HARDWARE_QUALIFICATION.md) defines the
read-only inventory, VM and separately authorized physical-test gates; the current
QEMU-specific image is not a physical test candidate.

Defense Factory is excluded by explicit operator steering. No security scan or
independent audit is claimed. Automated execution evidence does not establish
independent verification or human release approval.

## Failure preservation and next executable work

The first two-build check found a nondeterministic linker debug identifier. It was
removed with `/debug:none`, alongside the zero timestamp; subsequent builds matched.
The evidence parser initially rejected newly added paging events, as expected for
its closed schema; it was extended only for observed, specifically validated probes.
The local QEMU data directory was then supplied explicitly to eliminate a missing
optional ROM warning. These development runs remain in ignored local output;
clean acceptance and CI artifacts carry the promoted proof.

Next: own GDT/TSS and guarded exception stacks, implement/reclaim a bounded heap,
then enter restricted ring-3 mappings and demonstrate denied kernel access and
syscalls. After memory isolation, implement independently scheduled contexts,
preemption, accounting and fairness before adding process/capability lifecycles
and isolated storage drivers. No hard requirement or acceptance gate is waived.
