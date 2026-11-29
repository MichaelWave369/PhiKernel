# Operation Independence: Native progress

Master: [#34](https://github.com/MichaelWave369/PhiKernel/issues/34).
The controlling [mission](OPERATION_INDEPENDENCE_NATIVE.md) is preserved verbatim.
This candidate implements the initial native vertical; it does not complete nine phases.

| Phase / work item | Implementation | Build | Emulation | Hardware | Release | Gate still open |
| --- | --- | --- | --- | --- | --- | --- |
| 01 GENESIS — [#33](https://github.com/MichaelWave369/PhiKernel/issues/33) | Complete candidate | Verified locally | Verified locally; clean published-head receipt required | Unverified | Unqualified | Final clean CI receipt; broader issue #33 also needs later user/syscall gates |
| 02 MATTER — [#35](https://github.com/MichaelWave369/PhiKernel/issues/35) | Partial, IN_PROGRESS | Subset verified | Frame and CPL0 paging probes only | Unverified | Unqualified | General allocator/heap, owned GDT/TSS/stacks, actual ring-3 isolation |
| 03 TIME — [#36](https://github.com/MichaelWave369/PhiKernel/issues/36) | Partial, IN_PROGRESS | Subset verified | Owned IDT and xAPIC ticks only | Unverified | Unqualified | Contexts, preemption, calibrated clock, accounting, fairness/watchdog |
| 04 BOUNDARIES — [#37](https://github.com/MichaelWave369/PhiKernel/issues/37) | BLOCKED | No | No | No | No | User processes, scheduler, syscalls/capability IPC |
| 05 CONTINUITY — [#38](https://github.com/MichaelWave369/PhiKernel/issues/38) | BLOCKED | No | No | No | No | Native block I/O, filesystem, persistence, signed recovery |
| 06 SENSES — [#39](https://github.com/MichaelWave369/PhiKernel/issues/39) | BLOCKED; registry metadata exists | Metadata validator only | No native driver | No | No | Isolated services, PCI/MMIO/DMA/IOMMU and restart proof |
| 07 CONNECTION — [#40](https://github.com/MichaelWave369/PhiKernel/issues/40) | BLOCKED | No | No | No | No | Native network/display/input services |
| 08 INTEROPERABILITY — [#41](https://github.com/MichaelWave369/PhiKernel/issues/41) | BLOCKED | No | No | No | No | ELF loader, isolated runtime, syscall compatibility |
| 09 SOVEREIGNTY — [#42](https://github.com/MichaelWave369/PhiKernel/issues/42) | BLOCKED | No | No | No | No | Native session, persistent apps and bounded local computation |

The Phase 01 acceptance target is `EMULATION_VERIFIED`; per-commit suite/CI receipts
are authoritative. No JSON status in this repository independently certifies a
different commit. All hardware and release flags remain false. A phase with
verified subset probes stays `IN_PROGRESS`, not fully `EMULATION_VERIFIED`.

## Requirement-to-build register

| IDs | Requirement source | Implementation / verification | Dependency and status |
| --- | --- | --- | --- |
| N01.1–N01.4 | Phase 01: UEFI, entry, image, reference VM | `native/kernel/src/main.rs`, `uefi.rs`, `tools/image.py`, `tools/build.py`, `tools/run.py` | Implemented; real VM receipt |
| N01.5–N01.8 | Serial, identity, map, firmware exit | `io.rs`, `main.rs`; ordered nonce/identity/map/exit events | Implemented; stale-key recovery verified |
| N01.9–N01.11 | Panic, CPU, machine evidence | Panic/unexpected-fault modes; strict transcript/manifest verifier | Implemented; preserved real logs and negative cases |
| N02.1 | Physical ownership/release, quotas and exhaustion | `memory.rs`, actual `frame_probe` | Bounded subset; IN_PROGRESS |
| N02.2 | Own tables, guards and permissions | `paging.rs`, `arch.rs`; actual CPU faults and CR3 switches | CPL0 subset; user/heap/general lifecycle deferred |
| N03.1 | IDT/exceptions/APIC/timer | `arch.rs`, real IRQ counter | Shared foundation only; scheduling deferred |
| C01 | Normalized PhiOS boundary | `native/contracts/observation-v1.schema.json`, strict exporter | Implemented observation-only; no authority or execution integration |
| X01 | Nine evidence-admission criteria | `native/contribution.json`, `tools/admission.py`, CI | Technical gate and dedup fingerprint; human semantic review required |
| X02 | Legacy preservation registry | `native/registry/legacy-hardware.json`, validator/tests | Documentation-only; no compatibility promotion |
| X03 | Build provenance, SBOM, CI and regressions | Rust lock/toolchain, two builds, artifacts, Python baseline | Exact published-head CI required per candidate |
| N04–N09 | Remaining mission requirements | Phase issues above retain full gates | BLOCKED by missing native mechanisms; not scaffolded as implemented |

## Next executable tasks

1. Finish clean exact-head acceptance and review the preserved failure paths.
2. Own GDT/TSS and guarded kernel/exception stacks; implement/reclaim a bounded heap.
3. Enter ring 3 in separate user mappings and prove denied kernel access/syscalls.
4. Add independently scheduled contexts, preemption, accounting and bounded fairness.
5. Build process/capability lifetime and IPC before permitting isolated driver work.

NUMA, huge pages, additional architectures and physical Intel/AMD/NVIDIA support
remain research/qualification tasks. The operator's Windows workstation is a
future non-destructive target; this mission does not modify it.
