# Native bootstrap architecture decision R0

Historical R0.1 decision and limitations. The additive current
[R0.2 architecture contract](ARCHITECTURE_R02.md) supersedes the deferred memory,
scheduler and process statements for the explicit R0.2 reference profiles. The
R0.1 implementation and evidence remain a mandatory regression path.

Controlling source: [Operation Independence: Native](OPERATION_INDEPENDENCE_NATIVE.md),
SHA-256 `8d6add97ff548f6b63d78b20891f0a2b4be12f561fb199a519e0d98743eb4ffe`.
User authority permits implementation, isolated branches, draft PRs and actual VM
checks across achievable phases. It does not authorize merge, release or physical
installation. No requirements are removed by this bounded candidate.

## Decision

Retain the three tracks. L remains the existing Linux PhiOS path. N is an original
Rust `no_std` kernel under `native/`, with a deliberately small hardware reference.
C begins with the public, authority-free execution observation contract. No
adapter switches automatically and no constitutional Python internals enter PhiOS.

The long-term capability microkernel direction is suitable for explicit ownership,
small deterministic enforcement and restartable services. This bootstrap has no
user services or IPC yet and is not described as a completed microkernel.
Capabilities, leases, revocation and user drivers remain future acceptance work.
Models and weights remain outside privileged native code; no advisory input can
set page permissions, interrupt handlers, resource ownership or driver grants.

The UEFI target combines loader and kernel in one PE image. Before handoff it
uses only the minimal firmware ABI. After successful `ExitBootServices`, it never
calls firmware services, uses native COM1 I/O and takes ownership of exception
handling and page tables. A Linux development host, compiler and emulator are
build/test tools, not guest kernel dependencies.

## Mechanisms and unsafe boundaries

| Boundary | Rule | Measured / remaining |
| --- | --- | --- |
| Firmware ABI | Exact x64 offsets, bounded map buffer, descriptor/range validation; retry only GetMemoryMap/ExitBootServices | Real stale-key recovery; no allocator call after first exit attempt |
| Serial/fw_cfg/exit ports | Fixed QEMU profile; bounded serial polling; 32-hex runner challenge | Fresh correlation only, no cryptographic origin attestation |
| Physical frames | Conventional non-runtime RAM only; aligned, bounded owner/generation pool | Actual readback, wipe, stale/free/quota/exhaustion checks; general heap deferred |
| Page tables | Own supervisor-only hierarchy, image text RX/data NX, CR0.WP and EFER.NXE | Actual guard/write/NX/null faults; no ring-3 boundary yet |
| Fault assembly | Save integer registers, correct EFI/Win64 ABI, exact fault-site recovery | Unexpected supervisor fault panics; no task containment/IST stack qualification |
| xAPIC | Fixed verified feature/base, mask legacy PIC/LVT inputs, local EOI | Eight IRQs; no scheduler or calibrated clock claim |
| Recovery | New VM/firmware-variable copy and fresh nonce | Cold restart only; no persistent identity/authority restoration |
| Public observation | Closed schema, no paths/private internals, authority NONE, empty grants | Consumer must treat unsigned files as unverified reports |

The native target disables SIMD code generation and red-zone usage. The current
interrupt stubs do not preserve SIMD task state because no such task exists.
Before enabling SIMD, user tasks, SMP or alternate entry paths, that invariant
needs explicit implementation and tests. Boot stack exhaustion/double fault lacks
a separately qualified IST stack; this remains a release blocker.

## Research and licensing

The [seL4 documentation](https://docs.sel4.systems/projects/sel4/) informs the
minimal kernel/user-service boundary. No seL4 or Linux implementation code or
proof is incorporated; their results are not PhiKernel assurance. seL4 documents
GPLv2 for its kernel and separate user-code terms. Any future import requires an
exact license review rather than assuming a boundary permits copying.

The [Rust UEFI target](https://doc.rust-lang.org/rustc/platform-support/unknown-uefi.html)
supplies a supported `no_std` PE target and EFI calling convention. Firmware
declarations are original transcriptions of published ABI facts. The UEFI
[boot-services specification](https://uefi.org/specs/UEFI/2.11/07_Services_Boot_Services.html)
defines map-key retry behavior. No sample implementation is copied.

The existing root LICENSE/history/notices are preserved. The stale AGENTS wording
about proprietary state does not cause a relicensing change or exposure of
constitutional internals. Rust distribution notices are kept with build artifacts.
OVMF/EDK2 and QEMU are separately installed test components, not bundled in the
kernel volume. Their exact package copyright inventories remain authoritative;
OVMF includes BSD-2-Clause-Patent and other notices, and QEMU has GPL and other
component terms. No broad compliance or release certification is asserted.

## Accepted implementation choices and deferred work

An original FAT16 builder avoids host mounts and external filesystem code for the
single disposable boot payload. Raw UEFI declarations avoid third-party Cargo
dependencies in the first kernel. `/timestamp:0` and `/debug:none` remove linker
timestamp/debug-identifier nondeterminism; two target-directory builds must match.
That check does not yet prove reproducibility across all host OSes/toolchain builds.

The four-GiB supervisor identity map and firmware stack/GDT are temporary bootstrap
mechanisms. They must not be exposed to users. Owned GDT/TSS/stacks, heap, restricted
ring-3 spaces and syscall denial are the next executable memory/isolation rung.
Phase 03's IDT/APIC foundations support Phase 02 faults; this does not bypass the
memory gate for scheduling or the process gate for isolated drivers.
