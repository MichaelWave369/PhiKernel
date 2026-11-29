# R0.2 owned execution and continuity contracts

This additive [operator instruction](R02_SPEC.md) continues the retained nine-phase
mission. PR #43 and PhiOS #456 were already merged when work resumed. Source bases
were PhiKernel `87444e594b459b5fc124b302a698eddf6f91cc8f` and PhiOS
`4dabd106fcca4817b31e1775b8957d47fd008020`. R0.1 modes and permanent evidence remain
available unchanged. The current candidate uses explicit `r02*` build selectors;
the original normal boot stays the default regression profile.

## Track and authority boundary

L remains Linux PhiOS with its existing qualification checks and defaults. N is
the original Rust kernel and original freestanding assembly application. C is an
operator-selected unsigned observation file. Public v1 remains supported; v2 adds
the fixed bounds and measured R0.2 process-reference observations. PhiOS reports
both as **REPORTED_UNVERIFIED**, with authority NONE and no adapter changes.

Native handles authorize only the disposable VM's explicitly admitted actors and
objects. They are not ecosystem warrants, authenticated human identity, host
permissions, model authority, or a grant carried by an observation. An initial
operator-selected reference policy issues finite owner-bound handles. Lookup only
returns existing live rights; it cannot mint or expand a grant. Revocation reduces
rights. Task death removes even expired and revoked handles. Disk records contain
data, never live handles. Restart reinitializes the reference policy explicitly;
it does not reconstruct capabilities from recovered bytes.

## Owned machine state and memory

After `ExitBootServices`, R0.2 loads its own GDT, 64-bit TSS, code/data selectors,
IDT and stacks, then abandons the firmware stack. `SGDT`, `STR`, actual CS and RSP
are checked. TSS RSP0 selects the guarded IRQ/syscall stack; page faults use IST1,
and NMI/double fault have a separate IST2 emergency stack. All four stacks have
two unmapped guard pages. Eight actual faults verify the guards using IST1. IST2
is configured, but an actual double-fault recovery is not qualified.

| Resource | Fixed reference bound / rule |
| --- | --- |
| Physical pool | 512 conventional frames below 1 GiB; owner quota 96; generation-checked release and wipe |
| Kernel heap | 128 slabs of 256 bytes; requests 1–256 bytes, maximum alignment 256; identity records and IPC payloads; wipe/reuse and full exhaustion tested |
| Processes | Eight separately owned CR3 roots, one execution context per process |
| Kernel mapping | First 4 GiB supervisor-only; image text RX and data NX; null and stack guards absent; CR0.WP / EFER.NXE enabled |
| User code | `0x100001000`, private original code page, RX, supervisor cannot write without changing policy |
| User data | `0x100003000`, private RW/NX page |
| Foreign test page | `0x100005000`, present only in process 2 |
| Shared object | `0x100006000`, one distinct-owned physical page; mapping requires a preissued READ or READ+WRITE capability; NX |
| User stack | Two private RW/NX pages at `0x100008000`, adjacent unmapped guards |
| User heap | Four private RW/NX pages beginning `0x100010000`; release validates alignment, ownership and liveness |
| DMA memory | One static, supervisor-only, contiguous 32-KiB legacy queue plus one request buffer; trusted optional driver only |

Every process has a private user page-table branch. The common kernel PDPT
branches are supervisor-only even though the PML4 entry permits the separate
user branch. Kernel pointer copies walk the process's owned leaf table, check
range, overflow, U/P/W permissions, and a single-page bound before accessing the
physical frame through the kernel map. Cross-page messages are deliberately
rejected by this small ABI. User pointers never become unchecked kernel pointers.

On every trap, assembly captures the actual interrupted CR3, saves all integer
registers and FXSAVE64 state, and switches to the supervisor root before Rust
handles the request. CR3/root identity, CPU-pushed CS/SS, user return bounds and
owned trap-stack location are checked. Return forces IF, removes IOPL/NT/VM/TF,
preserves arithmetic/DF flags, restores FP/SIMD and registers, changes CR3 and uses
`IRETQ`. ABI layout offsets have compile-time assertions. FS/GS bases start at
zero, FSGSBASE and OSXSAVE are disabled. TLS, AVX, SMP and kernel preemption are
outside this reference. Initial legacy FP/XMM state is cleared before use.

The reference application seeds per-process integer, XMM0/XMM15, MXCSR and x87
control/ST0 sentinels; the kernel checks them across thousands of real traps.
Its loops also verify preserved argument/counter registers, return values and
carry flags. This is controlled-workload verification, not a general application
loader or proof for every possible instruction sequence.

## TIME

The xAPIC periodic interrupt drives a monotonic logical tick. Round-robin choices
are made from explicit RUNNABLE states; each quantum is one serviced timer tick.
RUNNING, BLOCKED, TERMINATED and FAULTED states are distinct. Sleep and IPC retain
saved frames without retaining a blocked kernel call stack. An owned idle context
uses `HLT`; timer interrupts wake sleepers. A six-tick CPU budget terminates the
deliberately stalled process. A 128-tick suite watchdog rejects noncompletion.

Accounting charges each serviced tick to exactly one running task or idle, and
separately counts blocked ticks. A runnable process must be selected within eight
ticks; the independent host verifier replays states, ready masks, cursor choices,
wake times, CPU/blocked/idle totals and maximum wait. Under the reference workload,
three healthy programs finish after at least four CPU ticks each while four
faulting programs and one stalled program are reclaimed. Kernel requests are
bounded and run with interrupts disabled; logical accounting includes the time
until the next serviced IRQ. This is not calibrated wall time or a hard real-time
guarantee. Portable scheduler proposals from other projects remain advisory.

## BOUNDARIES syscall ABI v1

The [canonical contract](../../native/contracts/syscall-v1.json) generates Rust
and assembler constants during each build. `int 0x80`, RAX number/result,
RDI/RSI/RDX arguments; other registers and safe flags are preserved. Error returns
are negative signed 64-bit errno values, with no Linux/POSIX ABI claim.

| Number | Operation | Enforcement |
| --- | --- | --- |
| 0 | EXIT | Remove address space, kernel record, private heap, capabilities, pending sends and shared mapping; reschedule |
| 1 | YIELD | Return the current context to RUNNABLE |
| 2 | SLEEP | 1–16 logical ticks; no retained kernel call stack |
| 3 / 4 | SEND / RECEIVE | Owner, handle epoch, rights, expiry, pointer and message bounds; 64 bytes, two endpoints, four queued messages per endpoint |
| 5 | REVOKE | Owner can reduce an existing handle; lookup cannot revive it |
| 6 / 7 | ALLOCATE / RELEASE | Exactly one 4096-byte aligned page per allocation, four-page process quota; invalid/double release denied |
| 8 / 9 / 10 | ARM / TICKS / REPORT | Explicit reference-workload instrumentation; not production service APIs |
| 11 | LOOKUP | Discover `echo` only through an already issued, live owner-bound handle with requested rights |
| 12 | MAP_SHARED | Map the single explicitly granted shared object; writable only with a WRITE grant; duplicate mappings denied |
| Other | Unsupported | Return -38 without invoking an operation |

Capability table: 32 slots, 32-bit nonwrapping generations, bounded resource IDs,
owner binding, rights and expiry. Slot reuse preserves generation history. The
reference issues receive and read-map rights to process 0; expiring send rights to
process 1; send, queue and read/write-map rights to process 2. The shared-negative
profile separately grants process 5 read-only mapping solely to test CPU write
denial. No user syscall issues arbitrary capabilities or chooses physical memory.

Three profiles execute positive programs and negative CPU cases:

| Profile | P3 | P4 | P5 | P6 |
| --- | --- | --- | --- | --- |
| `r02` | Supervisor read: #PF 5 | Other process's unmapped page: #PF 4 | Execute NX data: #PF 21 | OUT instruction: #GP 0 |
| `r02-permissions` | Supervisor write: #PF 7 | User stack guard: #PF 4 | Write RX user code: #PF 7 | CLI instruction: #GP 0 |
| `r02-shared` | Supervisor read: #PF 5 | Ungranted shared-page read: #PF 4 | Read-only shared-page write: #PF 7 | OUT instruction: #GP 0 |

These error bits and selector values come from CPU-created trap frames, not from
user self-report. Unknown user exceptions follow process cleanup/rescheduling;
the acceptance verifier rejects unexpected workload faults. Unexpected supervisor
exceptions fail closed. Test sentinel failures deliberately fail the reference
image; this profile is not advertised as an unrestricted native production OS.

## Executed next vertical: CONTINUITY and PCI foundation

After all task gates pass, explicit `r02-storage` performs read-only enumeration
of PCI root-bus functions, then uses only the attached `00:05.0` transitional
VirtIO block device. The device must be writable, offer FLUSH and have exactly 64
512-byte sectors. The legacy queue size is read, bounded to 1024, and fully backed
by contiguous supervisor memory. The reference Q35 compatibility machine exposes
1024 queue entries; this is not negotiated down through a nonexistent legacy
queue-size write. Requests are synchronous, range checked, finite-polled and
status checked, with volatile DMA accesses and memory barriers. Shutdown resets
the device and reads back queue reset and disabled PCI bus mastering.

This trusted kernel driver is a functional storage foundation, **not** an isolated
driver, DMA sandbox or IOMMU. User I/O is denied by the TSS; no user controls DMA
descriptors or PCI configuration. The boot image remains read-only and no physical
disk is attached. Only sectors 2–5 of the separate disposable 32-KiB file can be
accessed by this driver.

The original minimal store has one fixed named data object, `continuity`, in two
slots. Each has a 512-byte data sector and a matching 512-byte commit sector.
Writes flush data before writing/flushing commit. Format commits generation 1;
restart commits generation 2; the next execution writes and flushes generation 3
data and intentionally exits before its commit. A further cold boot recovers
generation 2 without modifying disk. Host-injected corruption of the remaining
valid slot makes another real VM reject the volume, preserve its bytes and stop.
Snapshots retain the actual nonzero sector bytes and complete-disk hashes.

The format checks exact canonical content, owner/name/length, matching generation
and CRC32. CRC32 is accidental-corruption detection, **not** authentication or
tamper resistance. Power-loss coverage is a controlled interruption at the
data/commit boundary after a real flush; arbitrary host power failure and device
cache misbehavior are unqualified. There is no general file API, signed image
update, cryptographic storage authorization, secure rollback or release recovery.
Phase 05 therefore stays IN_PROGRESS. Outward device/network/app integration
remains behind its unfulfilled storage, driver-isolation and runtime gates.

## Verification and provenance

R0.1's five VM cases and eleven parser/artifact rejections remain mandatory.
`r02_suite.py` adds nine real VM invocations: process profile twice, permissions,
shared memory, then format/append/interruption/recovery/corruption. It also
mutates actual captures for nineteen host rejection checks, separately counted.
All four R0.2 images must match two independently built target directories. A
strict closed parser, fresh nonce, source inventory, commit, executable/image,
emulator/ROM and firmware hashes bind every accepted run. Disk hashes form a
separate captured-byte chain. No fixture transcript is counted as execution.

The root license and R0.1 notices remain unchanged. No upstream kernel or driver
code is imported. The original assembly uses binutils as a host build tool;
unresolved relocations and warnings are rejected. Rust, assembler and objcopy
versions are recorded. Reproducibility is demonstrated on the recorded toolchain
and host profile, not universally across arbitrary platforms.

Primary architectural references: Intel's [SDM](https://cdrdv2-public.intel.com/868137/325462-089-sdm-vol-1-2abcd-3abcd-4.pdf)
for 64-bit interrupts/IST/IRET and FXSAVE/FXRSTOR; OASIS
[VirtIO 1.2](https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html)
sections 2.7, 4.1 legacy PCI and 5.2 block for layout/notification/flush rules.
These references inform original code; their specifications or implementations
are not copied as kernel source and imply no independent assurance.
