# Operation Independence: Native progress

Master: [#34](https://github.com/MichaelWave369/PhiKernel/issues/34); original
initiative [#33](https://github.com/MichaelWave369/PhiKernel/issues/33).
The original mission and R0.1 evidence are preserved. R0.2 continues from the
operator-merged #43 and PhiOS #456. The current candidate stays draft.

| Phase | Current implementation and executed scope | Remaining qualification gate |
| --- | --- | --- |
| 01 GENESIS — #33 | Native UEFI boot, exit handoff, reproducible image; original five VM cases retained | Exact-head CI for each candidate; hardware/release unqualified |
| 02 MATTER — #35 | Owned GDT/TSS, eight guarded stack boundaries, bounded heap, eight ring-3 address spaces, CPU permission faults and reclamation | Clean published-head R0.2 suite admission; bounded single-CPU reference only |
| 03 TIME — #36 | Real preemption, GPR/legacy FP/SIMD preservation, lifecycle, waits, accounting, fairness replay and stalled-task budget | Clean published-head suite; calibrated wall time, SMP and kernel preemption unqualified |
| 04 BOUNDARIES — #37 | Original user program, minimal syscall ABI, bounded owner/generation handles, expiry/revocation, IPC, shared-memory rights and discovery | Clean published-head suite; fixed embedded workload/service policy, no general executable loader |
| 05 CONTINUITY — #38 | IN_PROGRESS: real VirtIO writes/flush, restart persistence, interrupted-commit recovery and corruption rejection | General filesystem/service permissions, signed updates, rollback protection and recovery environment |
| 06 SENSES — #39 | IN_PROGRESS foundation: actual root-bus PCI enumeration and trusted kernel block driver | Isolated driver service, IOMMU/DMA isolation, driver restart containment; no physical compatibility claim |
| 07 CONNECTION — #40 | BLOCKED; no native networking/display/input/audio service | Storage and isolated driver/service prerequisites |
| 08 INTEROPERABILITY — #41 | BLOCKED; original flat user code executes, no ELF/WASM/POSIX loader | Runtime, file/service and compatibility contracts |
| 09 SOVEREIGNTY — #42 | BLOCKED; no native PhiOS desktop or local inference | Native services, persistent applications, compatibility and hardware qualification |

The [R0.2 architecture contract](ARCHITECTURE_R02.md) maps fixed limits, syscall
semantics, CPU fault cases and authority boundaries to executable code. The
[R0.2 report](R02_REPORT.md) distinguishes the implemented subset from the full
nine-phase mission. A passing local run is not exact-head CI or release authority.

## Executable verification register

| Requirement | Implementation | Required evidence |
| --- | --- | --- |
| R0.1 preservation | Existing native modes and evidence/native/r0.1 | Five real VM runs plus original rejection tests; 430 Python regressions |
| Owned machine state and guarded memory | native/kernel/src/r02/arch.rs, memory.rs; mechanisms.rs | SGDT/STR/CS/RSP, eight real guard faults, heap exhaustion/clearing, actual CPL3 faults |
| Contexts and time | r02/runtime.rs and arch.rs | Independent CR3 roots, actual timer preemption, FP/GPR sentinels, host schedule replay |
| Capability/process boundary | canonical syscall-v1.json, original userspace/r02.S | Positive execution; invalid/expired/revoked/foreign handles, pointer errors, IPC and shared mapping denials |
| Cleanup | Owned frame/slab/capability/message/shared lifetimes | Per-process reclamation, baseline/final frame equality, zero heap/cap/message/shared count and cleared reuse |
| Continuity subset | r02/storage.rs and journal.rs | Five actual storage VMs; data/commit/flush, captured sector hashes, read-only recovery and corruption rejection |
| C-track | observation-v1/v2 schema and exporter; PhiOS optional reader | Exact source/image/log pins; intake remains REPORTED_UNVERIFIED, authority NONE |
| Publication | Original workflow plus additive R0.2 suite | Exact published-head CI and retained raw logs; draft status; no automatic merge |

Next session starts with current draft/CI state, repairs any failures first, then
continues the unfulfilled Phase 05/06 gates. It must not reset the mission or
repeat completed native implementation. All physical and release flags remain false.
