# Operation Independence: Native progress

Master [#34](https://github.com/MichaelWave369/PhiKernel/issues/34), original
initiative [#33](https://github.com/MichaelWave369/PhiKernel/issues/33). The
nine-phase mission and R0.1/R0.2 evidence remain intact. Implementation #44,
evidence #45 and PhiOS #457 were operator-merged before R0.3; their associated
workflows and current mains were revalidated before modification. The operator
subsequently merged R0.3 implementation #46, evidence #47 and PhiOS #458. All
associated exact-head workflows and both current mains passed. Evidence #47
targeted the implementation branch after #46 had merged, so the continuation
carries its identical archive forward. The operator also merged authenticated-kernel #48 after all four workflows passed
at exact implementation head `861cb731528e119b37c6954b9b8f7afdc4c8697e`.
Its twenty-two new cases and all twenty-seven retained cases passed. The evidence
commit carries an immutable snapshot of that implementation; its own CI is separate.
Successful execution never implies merge authority.

## Reconciled phase register — 2026-11-30

The operator approved issue reconciliation. Six bounded reference milestones
(#33, #35–#39) are complete; #34 and #40–#42 remain open. See the SENSES closure checkpoint below.
The controlling nine-phase specification and historic checkpoints are unchanged.

| Phase / issue | Verified reference scope | Remaining gate |
| --- | --- | --- |
| 01 GENESIS — #33 CLOSED | Independent UEFI/QEMU boot, owned machine state, exact identity, negative evidence and authority-free bridge; #43/#44 | Physical/release qualification remains under master #34 |
| 02 MATTER — #35 CLOSED | Frame allocation/release, quotas, double-free/exhaustion, bounded heap, GDT/TSS/stacks, guard faults, distinct ring-3 roots; #44 | Broader resource scales and arbitrary hardware |
| 03 TIME — #36 CLOSED | xAPIC ticks, preemption, independent GPR/FP/SIMD contexts, lifecycle, interruptible waits, fairness, watchdog/stalled-task handling; #44 | SMP, calibrated wall time and preemptible kernel requests |
| 04 BOUNDARIES — #37 CLOSED | Actual ring-3 syscall denials, owner/generation/expiry handles, revocation, IPC/shared mappings, service discovery and cleanup; #44/#46 | General process API, POSIX, arbitrary programs (#41) |
| 05 CONTINUITY — #38 CLOSED | Native filesystem and permissions, persistent restart, interrupted writes/corruption, signed application and kernel updates, TPM floor, authorized rollback and independent recovery; #46/#48 | Repeated general updates, production keys, firmware/Secure Boot, encryption, general recovery tools (#34) |
| 06 SENSES — #39 CLOSED | Signed isolated block/NIC drivers, independent MMIO/DMA/interrupt domains, bidirectional CPU/DMA fault containment and authenticated restart with peer progress, legacy preservation registry; #46–#72 | Broader PCIe/physical device qualification remains under #34 |
| 07 CONNECTION — #40 OPEN | Ethernet/ARP/static IPv4/UDP/ICMP/loopback, bounded sockets, real wire capture, signed network service with filesystem transaction overlap; #50/#51/#66 | TCP/DNS/DHCP/IPv6, broader sockets/firewall, visible framebuffer/input/compositor/audio |
| 08 INTEROPERABILITY — #41 OPEN | Signed bounded static ELF64 and isolated native programs, reviewed portable continuity interfaces; #46/#48 | Actual portable language/WASM runtime, syscall/format compatibility matrix, POSIX/C/runtime research |
| 09 SOVEREIGNTY — #42 OPEN | Native prerequisites advanced; Linux fallback and authority-NONE observation preserved | Native PhiOS session, desktop/app environment and bounded separately licensed local model execution, restart/offline/recovery/shutdown |

### Exact implementation qualification

| PR | Tested head | Merged commit | Native CI / Python CI |
| --- | --- | --- | --- |
| [#43](https://github.com/MichaelWave369/PhiKernel/pull/43) | `9d6adf75f3051bdb10afe3614c13b1cd90c81d67` | `87444e594b459b5fc124b302a698eddf6f91cc8f` | [46230863802](https://github.com/MichaelWave369/PhiKernel/actions/runs/46230863802) / [46230863732](https://github.com/MichaelWave369/PhiKernel/actions/runs/46230863732) |
| [#44](https://github.com/MichaelWave369/PhiKernel/pull/44) | `632b0b65c740daff8d76f9654c53d069bfc5f9ee` | `8d59a00a2574c967b88f018ffa726e0c89bd1e5e` | [46238896564](https://github.com/MichaelWave369/PhiKernel/actions/runs/46238896564) / [46238896529](https://github.com/MichaelWave369/PhiKernel/actions/runs/46238896529) |
| [#46](https://github.com/MichaelWave369/PhiKernel/pull/46) | `faaae85f015ba02975e75b57865720220b691f17` | `4b3f70b243f247f89aa3d45bf89543c388216c43` | [46300762696](https://github.com/MichaelWave369/PhiKernel/actions/runs/46300762696) / [46300762746](https://github.com/MichaelWave369/PhiKernel/actions/runs/46300762746) |
| [#48](https://github.com/MichaelWave369/PhiKernel/pull/48) | `861cb731528e119b37c6954b9b8f7afdc4c8697e` | `c2280f14af3ad58e365cc457d4ae750cf806c5f9` | [46307546107](https://github.com/MichaelWave369/PhiKernel/actions/runs/46307546107) / [46307546143](https://github.com/MichaelWave369/PhiKernel/actions/runs/46307546143) |
| [#66](https://github.com/MichaelWave369/PhiKernel/pull/66) | `932b9acb41d1237aeb53adf03cbb8467468c755f` | `9f73602d1c3297c426f0e590b53aac77630bedff` | [46473028396](https://github.com/MichaelWave369/PhiKernel/actions/runs/46473028396) / [46473028399](https://github.com/MichaelWave369/PhiKernel/actions/runs/46473028399) |

All listed exact-head PR workflows passed (push workflows also passed). At
reconciliation, main Python CI [46474610952](https://github.com/MichaelWave369/PhiKernel/actions/runs/46474610952)
passed; main native CI [46474611009](https://github.com/MichaelWave369/PhiKernel/actions/runs/46474611009)
was still in progress. That separate gate is not inferred from PR success.

60 real VM cases are mandatory: 5 bootstrap + 9 R0.2 + 13 R0.3 + 22
kernel continuity + 4 network + 2 dual-discovery/staging + 2 dual-grant
+ 1 secondary execute + 1 secondary exchange + 1 dual service. The #66
exact-head native workflows passed the full set. This is emulation evidence
only; hardware/release flags remain false.

### SENSES closure checkpoint

[#72](https://github.com/MichaelWave369/PhiKernel/pull/72), tested head `2d7a00d0195d1625df69850fceab29234607dcc9`, merged main `1e094788b36a598f9bbc1965442af993587af1e6`: [PR native](https://github.com/MichaelWave369/PhiKernel/actions/runs/46539570486), [push native](https://github.com/MichaelWave369/PhiKernel/actions/runs/46539559448), [main native](https://github.com/MichaelWave369/PhiKernel/actions/runs/46542224167) and [main Python](https://github.com/MichaelWave369/PhiKernel/actions/runs/46542224005) passed. Main artifact [15438425062](https://github.com/MichaelWave369/PhiKernel/actions/runs/46542224167/artifacts/15438425062) inspected: source SHA256 `5add683e6a87f3ca50ba567401dafe02de8557c3c55af75e597419771cc0cdb7`, image SHA256 `90b0cf9a4119c5f9c5185e24e406c89f8d64a55096257187fb3c7e76c9f7becb`, serial SHA256 `b4957b6974f539b42bc8051b867d62a664c51caff1b997d677dd2bbddc4cb903`, QEMU 8.2.2, OVMF code SHA256 `ad23261d43116abc3747d59a7837fbf578c9586a8993f4eeba064cd07eccb083`. Actual requester-48 fault and one drained record, quiet vector 66, PID1108 generation 2, same primary identity/DMA digest, IRQ 13→33, frames 23→23, native exit 33; real wire/disk verifier passed.

All 66 real VM cases passed: the 60 previously recorded plus two primary
fault cases, two secondary terminal fault cases, and two secondary
restart cases. Original Phase 06 acceptance is met in the declared QEMU
reference. The preservation registry remains separate from operational
compatibility. Arbitrary PCIe bridges/devices, physical hardware, IOMMU-free
isolation, production keys and release readiness are unqualified under #34.
Phase 07 remains open. #73 exact head `56aeb2a7011d91116130c04b5f21fe67bf080de5` merged as `c0f2440cb673f44a337361e2e664d03138206e83`; native PR run 46548421482 and main run 46552888671 passed all 67 cases. Main artifact 15442605706 contains actual 1280x800 screen SHA256 `3f435118f24c2116d4d85d4eb28ede22c7f36b774786d75922ca3b7ad9de281d`, post-firmware and owned CR3. Next separate candidate adds case 68: isolated ring-3 drawing command, actual direct framebuffer denial and independent screenshot. No desktop, general GPU, input or compositor claim.

<details>
<summary>Historical pre-reconciliation phase register (preserved)</summary>

| Phase | Implemented and observed scope | Remaining gate |
| --- | --- | --- |
| 01 GENESIS — #33 | Native UEFI exit handoff, owned machine state and reproducible boot; five original VM cases retained | Every new exact-head CI set; physical/release qualification absent |
| 02 MATTER — #35 | Owned GDT/TSS, eight stack guards, bounded allocation/reclamation, independent ring-3 roots and actual CPU memory/I/O denials | Bounded single-vCPU references; arbitrary hardware and resource scales unqualified |
| 03 TIME — #36 | Real preemption, GPR/legacy FP preservation, lifecycle/IPC waits, tick accounting and bounded runnable starvation | SMP, calibrated wall time and kernel preemption unqualified |
| 04 BOUNDARIES — #37 | Original ABI, owner/generation/expiry handles, IPC/shared mappings; R0.3 adds checked service IPC and original static ELF programs | General process API, dynamic linking/POSIX and untrusted arbitrary program qualification |
| 05 CONTINUITY — #38 | General bounded file/directory API, persistent metadata/modes, isolated service, atomic snapshots and cut/corruption containment; application updates/rollback verified in merged R0.3. The verified extension adds a signed loader, native ring-3 kernel installer, epoch-1-to-2 activation, read-only one-use kernel rollback and independent recovery volume | Preserve exact-head CI; repeated general update cycles, firmware replacement, production key custody, encryption and general recovery utilities remain unqualified |
| 06 SENSES — #39 | Signed one-device warrant, scoped MMIO, delegated MSI-X, owned DMA and VT-d/interrupt remapping; actual user-driver CPU/DMA faults, revocation/restart and unrelated process completion verified on QEMU 8.2.2 and 10.0.13 | Preserve exact-head regression coverage; PCIe bridges, arbitrary/multiple devices, IOMMU-free isolation and physical hardware remain unqualified |
| 07 CONNECTION — #40 | Separately selected candidate executes original ring-3 VirtIO networking, ARP/static IPv4/UDP and loopback; real wire captures, permissions, owner-bound sockets and cleanup. CPU-driver recovery passed development execution | Four-case exact-head acceptance includes DMA faults and silent-peer deadlines; simultaneous storage/network ownership, general sockets, TCP/DNS/DHCP, framebuffer/input/audio remain open |
| 08 INTEROPERABILITY — #41 | R0.3 original bounded static ELF loader and signed application execution; reviewed portable continuity boundaries | No WASM, POSIX, hosted runtime/database/model port or generic application compatibility |
| 09 SOVEREIGNTY — #42 | Linux fallback and optional observation tracks preserved; model inference remains outside privileged execution | Native graphics/input/network/application environment and independent hardware/release qualification |


</details>

[Architecture R0.3](ARCHITECTURE_R03.md) records exact bounds and authority
semantics. The [authenticated kernel extension](AUTHENTICATED_KERNEL_R03.md)
adds a separate twenty-two-VM contract without reinterpreting the v3 application
receipt. [Portable continuity review](PORTABLE_CONTINUITY_R03.md) pins inspected
PhiMemory9, Memoria, PhiGenesis and Anchor/Capsule contracts without importing
unqualified runtimes. The preservation registry keeps archived-driver operational
status separate from original native driver evidence.

## Verification ledger

The original 430 Python regressions, ten core Rust tests, twelve R0.3 Rust policy/
parser tests and twenty-three host contract tests are required. Host fixtures are not
VM evidence. All fourteen R0.1/R0.2 real VM cases remain mandatory, supplemented
by thirteen R0.3 executions and twenty-two kernel-continuity boots. Raw logs, exact image/source/firmware/tool identities,
reproducible builds, CPU #PF/#GP and IOMMU negatives, persistent disk snapshots,
independent decoding, TPM counter readbacks and per-process/baseline reclamation
are the acceptance evidence. Local development captures are not published-head
qualification. CI must run the exact proposed source commit.

The L-track remains Linux PhiOS. The N-track is explicitly selected native
research. The C-track v1/v2/v3 receipt reader remains reported/unverified,
authority NONE, no grants and no adapter changes. Fixed reference programs are
not general-purpose operating-system support. Hardware and release flags remain
false; Daybreak Defense Factory is excluded.

The additive [network profile](CONNECTION_R03.md) requires four further actual
VM cases, for 53 cases per complete native workflow. It preserves all 49 earlier
gates and closed storage/boot observation profiles. Source and host codec
fixtures alone do not promote a phase.

The later multi-device extension raises the required native suite from 53 to 60
as recorded in the reconciled register above. Historical receipts remain scoped
to their original cases and exact tested commits. Issue closure is a scoped
reference milestone, not removal of later acceptance requirements.

### Native drawing checkpoint and keyboard candidate

#74 exact head `5d277857b6240c552344806892b0aad7d7751acb`, merged `3d3af6205bf793df244168f58dc41aa5af12b4cd`, native PR 46557233902 and main 46561322851, Python main 46561322850 passed all 68 VM gates. The ring-3 drawing reference is EMULATION_VERIFIED. #40 remains open: next additive 69th VM gate is a post-handoff i8042 polled keyboard challenge and before/after QMP screenshots; not yet qualified. No IRQ-driven input, user-space input delivery, mouse, compositor or desktop claim.

### Native keyboard checkpoint and IRQ candidate

#75 exact head `d2df252acf55de01f48795cb0b56ac579c212be6` merged `da48faa442a08931ab2079254083e44ca3d427db`; PR native 46562662269, main native 46563949108 and main Python 46563949070 passed all 69 gates. New separate IRQ keyboard candidate adds the 70th case: fixed QEMU GSI1/vector49 IOAPIC route, bounded IRQ byte acquisition with actual LAPIC ISR and EOI validation, controller and route retirement, identical live six-digit challenge and independent before/after screenshots. Timer is watchdog only during IRQ acquisition. No user-space delivery, general ACPI routing, physical hardware or desktop claim. Pending exact-head CI.

### Protected input candidate

#76 exact head 35475b2557da1086b11e12a34211b3ac3268033d merged f6f592daf8270606878abfbad397dda027bfc9f0; PR native 46567788632 and main native 46569109017, main Python 46569108991 passed all 70 gates. Separate 71st candidate r04-input-client combines IRQ1 and R0.2 owned user contexts, owner-bound input and drawing capabilities, blocked wait, validated copy, actual unauthorized port #GP, glyph request, revocation and resource reclamation. No general focus manager, signed input server, mouse, desktop or hardware claim. CI pending.

### Protected input checkpoint and pointer candidate

#77 exact head be721d1c70b7de8470715e0a80eb64e882bad04c merged fb4baf822590ce85135cdeb801f55e4d26da01e0; native PR 46581790837 and main 46583519447, Python main 46583519309 passed all 71 gates. Separate 72nd candidate r04-pointer exercises actual QEMU PS/2 relative mouse packets, signed deltas, cursor background restoration, bounds, press/release and click count, and independent before/each-step/final screenshots with fresh post-ready host challenges. Timer-paced supervisor polling first; no mouse IRQ or user-space pointer delivery yet. Pending exact-head CI.
