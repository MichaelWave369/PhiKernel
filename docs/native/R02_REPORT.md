# Operation Independence: Native — R0.2 candidate report

R0.2 continues the merged native bootstrap with owned machine state, actual
ring-3 execution, timer preemption, bounded process/capability IPC and resource
reclamation. It also advances the next executable CONTINUITY subset through real
VirtIO writes, cold-boot recovery and corruption rejection. It does not complete
all nine phases or qualify physical hardware, isolated DMA, signed updates or a
native PhiOS desktop. Draft review and exact-head CI remain publication gates.

## Resumed state

The requested PhiKernel #43 head `9d6adf75f3051bdb10afe3614c13b1cd90c81d67`
and PhiOS #456 head `bf42f5d8190e353246fcaab1ee77a9c36561a345` were already merged.
Branches start from main `87444e594b459b5fc124b302a698eddf6f91cc8f` and
`4dabd106fcca4817b31e1775b8957d47fd008020` respectively. The existing master #34,
initiative #33 and phase trackers #35–#42 remain the mission's single issue set.
The original full mission, R0.1 raw evidence and Python source are preserved.

## Implemented behavior

Own GDT/TSS/IDT and four guarded stacks replace firmware dependencies in the
R0.2 path. Eight real guard faults verify IST1 recovery. The 128-slab kernel heap
rejects owner/stale/double-free/exhaustion cases and clears reuse units. Separate
user roots and supervisor kernel mappings support eight actual CPL3 contexts.
An original application executes positive paths while deliberate instructions
cause CPU-checked permission faults; healthy contexts continue and terminate.

The xAPIC timer preempts saved contexts. Integer and legacy FP/SIMD state are
restored; distinct sentinels, argument/counter use and carry checks execute across
many thousands of traps. Runnable, running, blocked, terminated and faulted states
are explicit. Logical tick/CPU/blocked/idle accounting, round-robin fairness and a
stalled-process budget are replayed by a separate host verifier. Task termination
removes private pages, remaining user allocations, kernel records, queued messages,
shared mappings and capabilities; frame and heap totals return to baseline.

The canonical syscall ABI generates both kernel and user bindings. Owner-bound
generation handles enforce rights, expiry, revocation and reuse. IPC has bounded
copies and queue depth. Discovery returns only previously granted handles. A
shared page has explicit read versus write mapping rights and lifetime cleanup.
The [architecture contract](ARCHITECTURE_R02.md) records exact limits, syscall
semantics, CPU error bits, unsafe boundaries and unimplemented production APIs.

The subsequent storage experiment uses a trusted original legacy VirtIO driver
after the process gates pass. It enumerates root-bus functions, accesses only the
explicit disposable device, validates capacity/features/queue bounds and tests
out-of-range rejection. Four cold boots commit generation 1, commit generation 2,
flush generation 3 data without its commit, then recover generation 2 unchanged.
A fifth real VM detects injected corruption, resets the device and rejects the
volume without reformatting. CRC32 detects accidental corruption; it is not a
signature or protection against hostile storage. No recovered record carries a
capability or execution authority.

## Required verification and evidence

Existing regressions: 430 Python constitutional tests, original Rust/layout tests,
host image/contract negatives and all five R0.1 VM cases remain required. The
additive native host set has eight Rust tests and eleven Python test methods.
R0.2 adds nine real VM invocations, four two-build image comparisons and nineteen
host mutations of actual captures. Local preflight has exercised the complete
process and continuity sequences; promoted evidence requires a clean exact source
commit and successful published-head CI. The permanent R0.2 ledger records the
actual admitted source and raw-log hashes after clean acceptance.

CI checks out the proposed source head, preserves the original five-case suite,
executes the new suite and exports the public v2 process observation. Artifacts
retain EFI/FAT images, manifests, raw serial/stdout/stderr, source/tool/firmware/
emulator hashes, disk snapshots, admission and observations. Permanent Git evidence
is scoped to its explicitly tested published commit; newer heads need their own
exact-head CI. Rebuilding a documentation follow-up embeds that newer commit and
therefore produces a distinct image identity even if native source is unchanged.

Connected writer publication can produce different commit metadata from the
prepared local commit. Full Git tree equality is checked before publishing a
branch. Neither a local commit nor a successful push is treated as successful CI.
The live PR checks and `native-reference-<exact source SHA>` artifact identify
the final publication. Merge, release and physical installation remain human-owned.

## L-track and C-track

PhiOS's additive v2 reader preserves v1 intake and all default runtime selectors.
It imports only the normalized public fields, rejects expanded capability/resource
claims and reports unsigned data as REPORTED_UNVERIFIED with authority NONE and
no grants. It does not execute native code or authenticate the producer. The
actual installed-package intake receipt and source/schema pin are recorded in the
companion PhiOS candidate. Linux regression and both normal/QA image installation
and recovery checks remain required at its exact published head.

## Remaining dependency frontier

The bounded x86_64 reference establishes MATTER and TIME and the initial
BOUNDARIES mechanisms. Full storage service permissions, a usable extensible
filesystem, signed image/update manifests, authorized rollback and a release
recovery environment remain Phase 05 gates. Phase 06 has actual PCI/block-driver
foundations but no isolated driver service, IOMMU or restart containment proof.
Networking, input/display/audio, ELF/portable runtimes, native PhiOS sessions and
local inference remain unimplemented behind their dependencies. The legacy
hardware registry still claims no native physical compatibility.

Reference limits include single CPU, logical rather than calibrated wall time,
non-preemptible bounded kernel requests, a flat embedded original executable,
fixed task/service policy, unsigned research images and an honest host/compiler.
No Linux kernel is in the guest. Linux remains the development host and L-track
substrate. No physical disk, workstation firmware or host bootloader was changed.
Defense Factory is excluded; no independent audit or release assurance is claimed.

## Saved clean acceptance checkpoint

The prepared clean source passed all five R0.1 and nine R0.2 VM cases. The exact
published source `632b0b65c740daff8d76f9654c53d069bfc5f9ee` then independently passed
all nine R0.2 VM cases and exported v2 metadata. Its four two-build images, nineteen
parser rejections, raw logs, disk snapshots and exact identities are retained in
[evidence/native/r0.2](../../evidence/native/r0.2/README.md). The original prepared
regression identity is separately labeled. Current-head CI remains a separate gate.
