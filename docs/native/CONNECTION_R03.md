# CONNECTION: isolated native network reference

This is the separately selected `r03-network` candidate for Phase 07 #40. It
extends the original nine-phase plan, retaining all 49 prior VM acceptance cases.
The implementation uses one modern VirtIO network function at PCI `00:05.0`
(`1af4:1041`), one vCPU and a local anonymous-socket test peer. It does not attach
a writable disk or establish simultaneous storage/network device ownership.
The existing storage and authenticated-kernel profiles remain separate gates.

| Process | Current warrant | Boundary |
| --- | --- | --- |
| Driver, UID 0 | MMIO/DMA/IRQ plus NETWORK, 71 | Four MMIO pages, private 128-KiB DMA arena, vector 65, VT-d and interrupt remapping |
| Network service, UID 0 | NETWORK plus RAW_NETWORK, 2112 | Raw frame IPC; Ethernet/ARP/IPv4/UDP parsing runs at ring 3 |
| Original application, UID 1001 | NETWORK, 64 | Eight owner/boot/generation/expiry socket handles, scoped destination and port |
| Permission probe, UID 1002 | None | Lookup, guessed endpoint sends and hardware access must fail |
| Compute and PCI-I/O probes | None | Independent execution and actual CPU I/O denial remain required |

Every ELF and role warrant is authenticated before admission. `PHINET04` is a
separate driver policy from the block warrant. Lookup and send use the same
current route-right rule; a token is not a credential. The kernel stamps IPC
sender/UID/rights and checks buffers, reply ownership and lifetime. Network
authority cannot obtain raw driver access without RAW_NETWORK. Driver MMIO,
DMA frames and MSI-X follow the retained revocation/restart contract.

The original split-queue driver negotiates modern VirtIO, ACCESS_PLATFORM, MAC
and mergeable receive buffers. It uses two 16-entry queues and 2048-byte receive
buffers, validating a one-buffer 12-byte header. Ring, receive and transmit
ranges are disjoint by construction and compile-time bounds. Input beyond the
512-byte service-frame limit is dropped within the owned DMA arena. Checked
timer deadlines bound IRQ waits in this selected profile; legacy callers retain
their existing behavior.

The isolated service implements bounded ARP request/reply resolution, static
IPv4 and UDP, plus local loopback delivery. UDP payloads are 1–384 bytes, with
checksums required; IPv4 options, fragmentation, reserved flags and empty
datagrams are outside this profile. Sockets are scoped to the test peer or
loopback and port 3691, with one pending datagram per handle, eight handles and
finite tick lifetimes. Close and process exit clear queued data and descriptors.
The original program executes permission, stale/invalid/expired handle and
allocation-exhaustion tests before the actual network exchange.

`network_suite.py` builds the image twice and requires four actual QEMU processes:
normal Ethernet/ARP/IPv4/UDP exchange; driver `UD2` and fresh authorized restart;
out-of-domain DMA rejection and restart; and an unresponsive peer with bounded
native IRQ timeouts. The peer records raw guest frames and explicitly labeled
host test inputs. It verifies guest wire checksums and a fresh UDP challenge;
malformed ARP, Ethernet, IPv4 and UDP inputs exercise containment. Loopback is
reported separately from NIC traffic. Positive cases additionally replay the
retained CPU privilege, independent CR3, guard, tick/accounting, hardware-denial,
device-revocation and baseline reclamation contract. Host fixtures are not VM
evidence. Exact published-head CI remains the promotion gate.

Development failures remain labeled: the first run exposed an IPC route still
requiring the block warrant; real receive-header diagnostics then established
QEMU's feature-dependent buffer count; a further packet run caught overlapping
transmit/receive storage. The final rules use shared route authorization,
explicit feature negotiation and disjoint bounded DMA ranges. Failed captures
earn no qualification credit and remain available beside accepted evidence.

The DMA-negative case may produce one exact 60-byte zero-filled QEMU frame after
the blocked DMA read. It is preserved as a negative artifact and never counted
as valid ARP/UDP traffic. Acceptance additionally requires the actual IOMMU
fault/canary evidence, resource revocation, fresh driver admission and a complete
valid exchange afterward. Other malformed guest output remains a rejection.
Deferred IRQ timeout returns are recorded explicitly in the native errno log.

The first published network CI run on QEMU 8.2.2 / OVMF emitted an 86-byte
IPv6 MLDv1 report before any reference Ethernet exchange. The independent peer
rejected that first frame and exited, leaving the native client to time out.
The original [failed capture](https://github.com/MichaelWave369/PhiKernel/actions/runs/46312518705/artifacts/15330373315)
retains the raw bytes and rejection. The peer and offline verifier now recognize
only that exact first-frame control artifact, retain its bytes/hash and label,
and send no reply. It earns no native traffic or IPv6 qualification credit.
Repeated, altered or later instances still fail closed, and all original
ARP/UDP challenge, malformed-input, DMA and recovery gates remain mandatory.

Protocol references are the [VirtIO 1.2 specification](https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html),
[RFC 826](https://www.rfc-editor.org/rfc/rfc826),
[RFC 791](https://www.rfc-editor.org/rfc/rfc791),
[RFC 768](https://www.rfc-editor.org/rfc/rfc768), and
[QEMU network invocation](https://www.qemu.org/docs/master/system/invocation.html).
QEMU's v8.2.2 `hw/net/virtio-net.c` was inspected to understand receive-header
population; its implementation is not imported into this original driver.

This demonstrates a fixed one-peer program and bounded protocol subset. It
does not qualify TCP, DNS, DHCP, routing, general sockets, graphics/input, a
network recovery environment, deployment, physical hardware or a release.
The selected EFI image is trusted unchanged; this is not an additional tested
kernel-update transition. Production root custody and firmware replacement
remain open. Models and probabilistic policy stay outside privileged execution.
L-track Linux defaults and closed C-track v1/v2/v3 observations are unchanged;
the v3 application observation does not acquire network claims or grants.

## Additive ICMP echo candidate (post-#50)

The existing one-device profile additionally proposes synchronous IPv4 echo on
an owned, live, scoped peer socket, using the existing NETWORK route warrant.
Loopback handles and stale handles cannot invoke it; arbitrary destinations,
raw ICMP types, empty/oversized payloads and extra arguments are not admitted.
The user-space service validates Ethernet/IP addresses, IPv4 length/flags/TTL,
checksums, ICMP type/code, identifier, sequence and exact fresh challenge. No
kernel protocol parser or new raw-device right is introduced. The three existing
responsive VM cases must also exercise a real echo request and a reply after
rejecting bad-checksum and wrong-sequence packets; the silent-peer case retains
its original timeout gate. The independent peer preserves the additional three
raw inputs and the verifier requires the native echo completion report. This is
an implementation candidate until exact-head CI executes the expanded tests.
It does not prove general ping, two-native-VM communication, IPv6, TCP, DHCP,
DNS, concurrent block/NIC ownership, physical hardware or release qualification.

Concurrent devices remain a separate dependency: the current runtime owns one
Device, one Iommu, one driver slot and a fixed BDF/IRQ/IOVA. A combined profile
must separate requester domains, context entries, interrupt routing, per-device
revocation/reset and DMA ownership before accepting simultaneous I/O. Do not
reuse a single global device domain or widen the existing warrants to do so.

## Multi-device foundation candidate (post-#51)

The kernel allocates separate, initially empty VT-d translation trees for two
fixed bus-zero requester IDs. The current one-device profile still admits only
00:05.0. The second requester (00:06.0) remains default-denied: no context is
published, no interrupt-remapping entry or signed device warrant is assigned,
and no driver is started for it. Hardware domain IDs are stable and distinct
from software lifecycle generations. The active domain uses checked generation
and frame ownership; binding rejects duplicate or overlapping frames, unknown
requesters, stale generations and invalid frame addresses. Revocation clears
only the selected requester context and page table and completes global context
and IOTLB invalidation before releasing its recorded ownership. The current
runtime still disables bus mastering and resets the selected device first.

Host Rust tests cover two simultaneous **policy** bindings, rejected cross-domain
aliases and independent release/restart. Those tests are not DMA execution
proof. The existing 53 actual VM cases remain required unchanged, including
real DMA fault and driver restart in the single-device profiles. A two-device
VM still needs distinct signed warrants, per-device memory owners, MSI-X/IRQ
routing, device discovery, runtime driver slots, fault dispatch and end-to-end
concurrent storage/network evidence. No simultaneous I/O is claimed or promoted.

### DMA fault retirement ordering repair

The #52 PR checks passed, but its merged main push `7eb7469` failed the
storage DMA-negative case: the actual forbidden write was denied, the canary
remained intact, generation 1 was revoked and generation 2 admitted, then an
identical SID/address/reason record triggered `R03_UNEXPECTED_DMA_FAULT`.
[Failed CI artifact](https://github.com/MichaelWave369/PhiKernel/actions/runs/46319325055/artifacts/15332373981)
retains that trace and QEMU's fault-compression diagnostic. The prior fault
handler acknowledged the record before the device had been stopped. The new
handler peeks without acknowledgment, revokes and resets the old device, then
drains matching records before admitting a replacement. It bounds enumeration
by CAP.NFR and the mapped register page, rejects overflow, unrelated faults or
remaining pending records, and rechecks the canary. A distinct retirement-drain
event documents ordering without treating multiple hardware records as multiple
successful driver recoveries. Unexpected faults after replacement remain fatal.
Historical receipts without the new event remain readable. All existing VM
acceptance cases remain required; CI must validate the repair.

### Device-specific warrant and interrupt identity candidate (post-#53)

The active admission path now authenticates the image against a closed driver
profile, including exact epoch, UID, rights and signed resource identity, and
passes the validated warrant into hardware assignment. Legacy PHIDRV03 and
PHINET04 identities remain unchanged. The reserved PHINET05 secondary NIC
identity specifies requester 00:06.0, vector 66, and its own deterministic DMA
owner and interrupt-remapping slot. The signed byte layout binds requester,
vector, page counts, IOVA and restart scope; the closed profile derives owner
and IRTE from that identity. Only the primary selected profile may reach device
assignment; secondary translation context and IRTE remain absent. The actual
primary interrupt-remap entry is derived from its selected profile, and DMA
allocation/reclamation verifies the profile-specific owner and exact page count.
Host signed fixtures reject substitution, altered resource fields, altered
rights, role, epoch and image. They do not demonstrate a second device executing.
All 53 existing VM tests remain required; concurrent storage/NIC, the second
IRQ handler and independent runtime driver lifecycles remain unqualified.

### Fault observation race repair (during #54)

Exact head `0d284ea1` passed the Python, host and signed-warrant tests,
ordinary network and CPU-driver-fault VM cases, but its network DMA-negative
case stopped with R03_IOMMU_UNACCOUNTED_FAULT before recording the denied
read. The [failed artifact](https://github.com/MichaelWave369/PhiKernel/actions/runs/46322036212/artifacts/15333804925)
contains the raw panic, QEMU translation failure and separately labeled
zero-filled DMA-negative frame. The scan-before-status observation is racy:
a new fault can arrive after the scan and before the pending-bit read.
The repair samples status on both sides of the record scan and retries a
pending/no-record observation for at most 1024 scans, without acknowledging
any record. Overflow is fatal even with a visible record, and unresolved
pending state remains fatal. The existing reset, revoke, drain and readmit
sequence and exact fault identity checks are unchanged. Host tests reproduce
the interleaving and verify overflow and unresolved pending rejection; they
are not VM evidence. Actual CI must confirm the diagnosis and repair.

### Requester-specific interrupt accounting candidate (post-#54)

The IDT already includes entry stubs for vectors 65–67. An entry stub is not
an active hardware grant. The runtime now replaces the shared pending count
with a requester/vector/driver-PID/generation ledger, activated on successful
primary device assignment and retired after device revocation. Delivery,
consumption and retirement check the live route; teardown rejects retained
routes or completions. Reserved vectors 66 and 67 fail closed rather than
being interpreted as user exceptions or primary-driver completions. The
current hardware IRTE and single-device scheduler remain unchanged.

Host policy tests cover independent pending counts for two routes, denial of
inactive vectors, duplicate owners, mismatched identities, stale generation
consumption, and independent retirement. These are not dual-device hardware
or interrupt-remapping execution tests. CPU vectors do not themselves encode
a generation; delayed hardware IRQ retirement across driver restart still
requires separate hardware-level validation before enabling concurrent
routes. All 53 existing VM cases remain required. Secondary NIC assignment,
IRTE activation, independent scheduler slots and actual simultaneous I/O
remain unqualified.

### Bounded APIC restart quarantine candidate (post-#55)

The current reference driver may not immediately reuse its vector after a fault.
The actual primary-device revoke path checks the MSI-X function-mask readback
alongside reset and bus-master disable. The runtime acknowledges the current
vector before fault retirement, removes the old software route, then defers
readmission until a timer observation finds the local xAPIC IRR and ISR bits
clear after at least one quiet tick. A vector received during this interval is
logged separately as retired, never credited to the next driver or used to
wake its waiters. The quarantine has a 16-tick and 64-retired-vector bound;
unresolved state fails closed. The verifier checks recorded retirement order
and bounds when present, preserving historical receipts. Host tests cover
pending/in-service observations, quiet-time restart and bound failure.

This is a reference xAPIC observation and bounded quarantine, **not** a full
hardware IRQ retirement proof: MSI-X PBA, in-flight posted messages and IEC
invalidation still require explicit treatment before concurrent-device
qualification. No second requester, IRTE or driver has been enabled. All 53
previous VM gates remain mandatory; new exact-head CI must establish that
fault recovery still succeeds with the deferred readmission path.

### Private MSI-X PBA retirement candidate (post-#56)

The active reference now discovers the MSI-X pending-bit array (PBA) and
complete table from the PCI capability, rejects duplicate capabilities and
overflowing, overlapping or cross-page table/PBA layouts, and maps both
privately. All table entries are masked and checked before only entry zero
is configured for the authorized route. The device PBA is read-only to the
kernel's retirement path: it never writes bits to fabricate clearance.
Restart requires the entire bounded PBA to be clear while the device is reset,
bus mastering is off and the function mask is set. PBA pending participates
in the existing bounded quiet interval alongside APIC IRR/ISR; a persistent
pending state fails closed. Readmission checks the PBA again before mapping
new DMA pages. The verifier checks the new event's ordering when present;
historical receipts remain readable.

Two host tests cover the private layout and pending-device restart gating.
This candidate adds real PBA register observation but does not claim an
architectural drain of all posted messages or interrupt-entry-cache
invalidation. No second device or IRTE is enabled. All 53 existing VM gates
remain mandatory; exact-head CI must demonstrate the revised reference path.

### Queued VT-d invalidation and interrupt-entry lifecycle candidate (post-#57)

The single-device reference now owns a private legacy 128-bit invalidation
ring and a separate completion page. The ring starts empty and QI remains
enabled throughout the boot. Each bounded batch submits global context,
IOTLB and interrupt-entry-cache invalidation followed by a fenced status
write; DMA drain flags follow advertised CAP.DRD/DWD support. Completion
requires matching hardware head/tail and a fresh nonzero hardware-written
token, with queue errors and timeouts fatal. No mixed register-based
invalidation while QI is active.

All IRTEs start absent. The signed primary device assignment publishes its
source-validated IRTE and waits for invalidation completion before enabling
MSI-X. Revocation masks, resets and disables bus mastering, clears that
IRTE and completes invalidation before releasing DMA mappings. The existing
PBA and APIC quarantine still applies before restart. The reserved secondary
entry remains absent. Two Rust tests check descriptor encodings, ring wrap,
fresh completion identity and queue errors. Fresh storage, network and
boot-chain runners explicitly require the new ordered IRTE publish/retire
receipts; historical verification can still read old receipts. No new
qualification is claimed until CI runs all 53 existing VM cases.

References: Intel VT-d Architecture Specification, queued invalidation and
interrupt-entry-cache sections:
https://cdrdv2-public.intel.com/831418/vt-directed-io-spec.pdf
. This is an original bounded legacy-QI implementation, not proof of all
physical posted-message drain behavior, multi-device operation, or release
qualification.

### Requester-specific driver lifecycle candidate (post-#58)

The runtime now uses a bounded requester-indexed lifecycle ledger rather than
shared driver-ready, fault and restart fields. The selected primary profile
alone is configured at boot; its restart budget is one only for the two
explicit fault cases, otherwise zero. Admission binds the authenticated
profile, PID and monotonically increasing device generation. A readiness
report must identify the active generation, with a real interrupt in that
generation additionally required for the block driver. Interrupt delivery,
DEVICE and IRQ_WAIT validate the active owner. Hardware/IRQ revocation precedes
lifecycle retirement and clearing the old device capability. Restart budget
is consumed only after the existing fault/interrupt retirement quarantine;
closed lifecycle state is checked at teardown. No second requester is
configured in the actual kernel.

Two host tests exercise independent readiness and restart budgets for two
configured policy records, disabled-profile rejection, stale identities,
readmission ordering and budget exhaustion. These are policy tests, not
simultaneous driver scheduling or hardware evidence. The existing 53 VM gates
are unchanged and must pass at the published head. Next steps require
independent scheduler slots, device discovery and actual concurrent I/O.

### Checked requester-to-scheduler binding candidate (post-#59)

The real native scheduler now exposes a checked faulted-slot recycle operation
that returns the retired CPU charge, resets only the chosen slot, and refuses
running, runnable, blocked, empty, terminated or out-of-range slots. The
runtime uses it for driver restart after hardware retirement, checking that
the previous capability, memory owner and pending mailbox/wait are gone.
DMA fault dispatch and IRQ wakeups resolve the active requester, PID and
generation to its configured scheduler slot, check task identity/state, and
never blindly wake slot zero. The historical primary slot remains zero; the
future secondary NIC slot eight is reserved in policy and explicitly denied
by the current eight-slot runtime capacity. Existing IPC role numbering and
the reference scheduler fairness bound are unchanged.

A real host Scheduler<9> test exercises independent peer execution and
CPU accounting across faulted-slot recycling; a lifecycle test covers
requester-specific slot lookup, stale PID/generation and capacity denial.
These are host mechanism tests, not concurrent VM device evidence. The
next milestone is a separate expanded-capacity native profile with two
actual driver slots, independent hardware discovery and signed service
admission. Existing 53 VM gates remain mandatory. No secondary device,
DMA grant or IRQ route is enabled by this candidate.

### Expanded combined-topology discovery candidate (post-#60)

The explicit r03-dual-discovery build has ten scheduler slots, retaining
historical primary roles and reserving slots eight and nine without admitting
either. It discovers actual modern VirtIO block 00:05.0 and NIC 00:06.0 in
one QEMU guest, validates separate MMIO and MSI-X page sets, and requires an
include-all DMAR unit for the bounded reference topology. The NIC is reset
and bus mastering and MSI-X remain disabled. Before service admission and
after teardown the kernel checks the secondary context, IRTE, DMA leaf
entries, memory owner, lifecycle and reserved slots are absent/empty.
The host verifier requires both ordered denial checkpoints, exact identity,
primary storage and DMA fault recovery evidence. No secondary device grant
or user-mode NIC execution is permitted. Two new actual VM cases (format
and DMA fault) are required separately from the existing 53. An isolated
inherited socketpair supplies the inert NIC backend; no host network
forwarding. Existing reference modes retain eight slots and their exact
contracts. Combined topology is not simultaneous I/O qualification.

### DMAR scope correction (during #61)

Both original push and PR runs reached a checksummed DMAR with one segment-0
DRHD, flags=0, explicit endpoint scopes 00:05.0 and 00:06.0, then panicked
with R04_DMAR_DUAL_SCOPE_REQUIRED before IOMMU setup. The previous candidate
incorrectly required INCLUDE_ALL. The corrected bounded parser validates the
whole DMAR structure list, accepts exactly one segment-zero DRHD with
INCLUDE_ALL or both exact endpoint scopes, and rejects missing, duplicate,
wrong-segment, malformed and multiple-unit configurations. A new receipt
binds this coverage to the selected IOMMU base; the verifier cross-checks
the raw scope events. Two host tests cover these policies. No secondary grant
or DMA/IRQ authority is added. All 55 VM gates remain mandatory.
Failed artifacts:
https://github.com/MichaelWave369/PhiKernel/actions/runs/46354976781/artifacts/15348441274
and
https://github.com/MichaelWave369/PhiKernel/actions/runs/46354971875/artifacts/15347852095
.

### Authenticated secondary-driver staging candidate (post-#61)

The actual freestanding NIC driver ELF is now signed for PHINET05
(00:06.0, vector 66, epoch 1, UID 0, rights 71) and embedded only in the
combined discovery image. The kernel authenticates its exact image and
resource warrant, rejects cross-profile substitution and a modified
signature, and loads its ELF into a private PID-108-owned address space
while the primary block device is granted. All MMIO/DMA pages must be
unmapped in that space; the reserved scheduler slot remains empty, and
no secondary context, IRTE, device capability or lifecycle is published.
The staged space stays allocated across the primary workload (including
the existing DMA fault/restart case) and is wiped/reclaimed at teardown.
Fresh dual discovery runners require the exact signed image and manifest
hashes, ordered staging/reclamation receipts and unchanged prior denial
checks. A host verifier test rejects wrong identity, signatures, authority
and incomplete cleanup. Historical receipts remain readable without this
new requirement. CI must qualify all 55 existing VM gates. This is actual
authenticated executable staging, not a scheduled or hardware-authorized
secondary driver; next comes separately gated hardware admission and
secondary interrupt handling.

### Secondary hardware table grant candidate (post-#62)

Separate r03-dual-grant profile retains the original discovery/staging
profile and all 55 prior VM gates. The exact authenticated PHINET05
warrant allows a kernel-owned 32-frame DMA reservation (owner 901),
actual requester 48 context/domain 2 and source-validated IRTE index 1
(vector 66). Per-entry generation tracking and hardware queued-invalidation
completion tokens are independent of the primary entry. Actual table
readbacks check both active mappings, distinct DMA frames and owner counts
before workload, after primary DMA-fault readmission, and before retiring
the secondary. Retirement clears IRTE/context and leaves, completes
invalidation and releases all secondary frames while primary authority
remains present; teardown then retains all prior denied-state and staged
executable reclamation checks. The NIC is reset, function-masked,
MSI-X disabled and bus mastering off throughout. No secondary user
MMIO/DMA mappings, capabilities, scheduler admission or actual NIC
traffic are granted. This qualifies table publication/retirement only
if exact-head CI passes two additional real VM cases, format and DMA-fault,
bringing the mandatory suite to 57. Active device delivery and concurrent
I/O remain next gates. Physical hardware/release remain unqualified.

### Authenticated secondary ring-3 execution candidate (post-#63)

The separate r03-dual-execute format-only reference retains the prior 57
VM cases and adds one new case. It takes the authenticated staged NIC
ELF and prepared hardware tables, maps the NIC's four private MMIO pages
and 32 DMA frames into the distinct PID-108 address space, sets MSI-X
remappable handle 1, enables bus mastering, and admits slot 8 with a
separate capability, lifecycle and IRQ route. Actual vector 66 delivery
is accounted independently of vector 65. The ring-3 NIC driver performs
one bounded TX with a boot-cookie challenge through the isolated QEMU
socket, then parks without publishing a network service. The independent
host validates exact length-prefixed bytes and the boot cookie, allowing
only the previously observed exact firmware startup frame as an optional
prefix. Storage still executes its unchanged filesystem workload, and
the secondary hardware is retired, DMA reclaimed and its process closed
before primary teardown. New verifier receipts bind the ELF, IRQ, TX,
hardware enable, table retirement and process cleanup; no claim of full
concurrent networking service or active cross-device fault recovery.
Local Rust/QEMU not executed; exact-head CI required (58 total VM cases).

### Secondary execution compile repair (during #64)

Both the original push and pull-request native workflows failed the three
R0.3 image-build jobs with the same parser diagnostic at runtime.rs:482:
missing closing delimiter in the secondary IRQ route assignment. The
32 Rust policy/mechanism tests and non-R0.3 native-reference job passed;
R0.3 VM execution did not start. Correct the delimiter and use checked
slot lookups in the shared denial and completion paths so legacy eight-slot
builds do not directly index reserved slots eight/nine. No hardware,
wire, teardown or VM acceptance requirement is removed. The repaired
head requires fresh CI on all 58 cases; it is not qualified by this repair.

### Secondary bidirectional hardware challenge candidate (post-#64)

Retains the prior 58 mandatory VM cases and adds a separate format-only
r03-dual-exchange case. The real authenticated slot-8 NIC driver sends
the existing boot-cookie hello, receives a single independent random
128-bit host challenge through its real VirtIO RX queue, validates the
frame tuple and cookie, and transmits the exact challenge in an ACK.
The host isolated socket peer emits its challenge only after seeing the
exact hello and saves both directions' raw length-prefixed bytes. The
verifier requires ordered ring-3 TX/RX/TX completion counters, at least
two actual vector-66 interrupts, exact received and echoed challenge
reports, and all prior storage and independent teardown evidence.
A negative host test rejects missing/duplicated/truncated/altered frames
and wrong challenge reports. No external network, IP service, secondary
restart or active cross-device fault qualification. All 59 VM cases
must pass at the exact candidate head. No local Rust/QEMU qualification.

### Isolated concurrent IP service candidate (post-#65)

Separate r03-dual-service format-only profile retains 59 prior VM cases.
The actual network service is a separately authenticated UID-0 process in
slot 9 / PID 109 with NETWORK and RAW_NETWORK rights only. Explicit IPC
routes admit only PID-102 client to the network service and PID-109
service to slot-8 NIC; existing storage routes remain intact. The same
signed filesystem client receives NETWORK (not RAW_NETWORK) only in this
profile. It opens a filesystem transaction, then exercises UDP and ICMP
through the user-mode network service and real secondary NIC, before
continuing the unchanged filesystem workload and committing durable data.
The isolated existing peer validates boot-specific ARP/UDP/ICMP wire
traffic and injects its malformed packets; independent checks require
real completion, route evidence, denial and socket cleanup. Teardown
reclaims service, driver and storage authority. No external network,
general-purpose socket API, active dual-device fault recovery, physical
hardware or release qualification. Exact-head CI must run all 60 VM
cases; local Rust/QEMU not executed.

### Dual IP service verifier repair (during #66)

Both original push and PR native workflows completed the real combined
guest with exit code 33 and r03_complete, baseline/final frames 23/23,
33 primary IRQs, and valid disk generation 2. Both were rejected by the
host verifier at "dual service route evidence missing": it mistakenly
looked for SEND (3) instead of LOOKUP (4). The raw captures contain one
client LOOKUP denial (-13), two service LOOKUP denials (-13), and one
service DEVICE denial (-9). The exact allowed IPC routes and operation
sets were present. The observed sequence (begin, first network request,
client result, first commit) was 301/309/504/846 in PR run and
249/257/460/802 in push run. Correct the verifier and require these
three distinct denial categories, retaining transaction-order and route
restrictions. Regression test rejects missing receipts, SEND substituted
for LOOKUP, unauthorized direct NIC IPC, and premature commit.
Prior captures are diagnostic evidence only, not qualification of the
repaired head. All 60 VM cases remain mandatory.
Raw artifacts:
https://github.com/MichaelWave369/PhiKernel/actions/runs/46398360932/artifacts/15368278436
and
https://github.com/MichaelWave369/PhiKernel/actions/runs/46398348650/artifacts/15368827638
.

### Active primary-driver recovery beside a live network service (post-#67)

The r03-dual-service suite retains its format case and adds primary CPU
fault and DMA-denial cases (62 mandatory real VM executions total).
The original primary block driver waits for the independently initialized
secondary NIC/service only in the new fault cases, then injects at the
first post-ready block request. Kernel readback checkpoints before fault,
after primary revocation, and after generation-2 admission require the
same active secondary lifecycle, IRQ route, private process roots, owned
DMA frames and actual requester-48 context/IRTE. The primary is absent at
the middle checkpoint; the secondary remains admitted throughout.
The verifier binds all three checkpoints to actual primary fault and
revocation/restart receipts and requires subsequent real secondary IRQ
and ring-3 queue completion, UDP/ICMP wire exchange within the original
filesystem transaction, persistent disk verification and full teardown.
Negative tests reject changed peer identity, frame digest, lost binding
and incomplete checkpoints. No claim of traffic during the short IRQ
quarantine itself, secondary-driver fault/restart, physical hardware or
release qualification. Exact-head CI required; local Rust/QEMU not run.

### Reverse containment: terminal secondary CPU fault candidate (post-#68)

The separate r03-dual-nic-retire format-only profile retains all 62 prior
VM gates. After real UDP and ICMP traffic, while the filesystem transaction
is open, the kernel sends a profile-specific control message to the
authenticated NIC driver. Only kernel-originated messages can trigger its
intentional ring-3 UD2. The client waits for fault retirement before
continuing storage. The kernel checks primary identity and actual hardware
binding before the fault, after secondary reset/IRTE/context removal and
process/DMA reclamation, and immediately before final primary teardown.
Secondary zero-restart-budget lifecycle is closed with its fault retained;
late retired IRQs are bounded and never credited to a live driver.
Actual primary IRQ progress and commit after fault are mandatory, together
with existing exact wire, persistent disk, route/permission, socket and
resource reclamation checks. Tests reject changed primary identity, DMA
digest, lost binding or absent progress. This is controlled shutdown
after a CPU fault, not secondary restart, secondary DMA fault, or continued
networking after NIC failure. 63 mandatory VM cases; exact-head CI required.
No local Rust/QEMU, physical hardware or release qualification.

### Reverse containment: terminal secondary DMA fault candidate (post-#69)

Preserve all 63 prior VM cases including the separate CPU terminal
retirement case. A new r03-dual-nic-dma-retire format-only profile
uses the existing real VirtIO TX fault mechanism after UDP/ICMP, while
the filesystem transaction is open. Only the authenticated driver in
this explicit profile receives the kernel test-canary IOVA; a kernel-origin
control selects the DMA experiment. Actual requester-48 VT-d fault at
that unmapped canary address is required. The kernel requires a prior
armed report and checks the unchanged canary, revokes the secondary
hardware and process, drains only matching retired fault records,
then checks primary identity and actual binding. Healthy process
syscalls and vector-65 interrupts are not discarded when the asynchronous
NIC DMA fault is noticed on their traps. The retired NIC cannot resume.
The client proceeds to the same filesystem commit and complete teardown.
Verifier rejects wrong requester, in-domain addresses, missing/early
drain, CPU exception substituted for DMA fault, changed peer identity
and absent post-fault storage IRQ/commit evidence. Raw wire and disk
checks remain mandatory. 64 actual VM cases required. No secondary
readmission or post-fault NIC traffic yet; no physical/release claim.
Local Rust/QEMU not executed; exact-head CI required.

### Secondary DMA wire artifact repair (during #70)

Both original native continuity/senses workflows completed the new guest
with r03_complete, 33 primary interrupts, baseline/final frames 23/23,
requester 48 VT-d fault reason 6 at IOVA 232456192, unchanged canary,
one drained fault record and unchanged primary identity/binding. Both
raw guest captures ended with the exact same 60-byte all-zero Ethernet
frame (SHA-256 5dcc1b5872dd9ff1c234501f1fefda01f664164e1583c3e1bb3dbea47588ab31).
The old strict service verifier rejected this QEMU negative DMA-read
artifact as an invalid source MAC, despite successful guest containment.
Reuse the existing isolated peer's narrow DMA_BLOCKED_ZERO_FRAME
classification ONLY in the secondary DMA retirement profile. The
offline verifier requires the actual serial DMA fault/drain first,
permits zero or one exact terminal 60-byte all-zero artifact (QEMU
behavior may vary), retains its raw bytes and peer event digest,
records its count separately and excludes it from successful traffic.
Full ARP/UDP/ICMP sequence and 14 host inputs remain mandatory. No
response to the artifact; wrong size, nonzero, duplicate, nonterminal
or wrong-profile frames remain rejected. This is not a no-frame-on-wire
claim, nor physical NIC qualification. Original artifact links:
https://github.com/MichaelWave369/PhiKernel/actions/runs/46494363285/artifacts/15413777276
and https://github.com/MichaelWave369/PhiKernel/actions/runs/46494348968/artifacts/15413783060.
All 64 VM cases remain mandatory at the repaired head.

### Secondary CPU fault readmission candidate (post-#70)

Separate format-only r03-dual-nic-restart case preserves the prior 64 VM
gates. Initial NIC PID108/generation1 initializes and serves device info.
With storage transaction open, client requests a kernel-origin CPU test
fault and waits. NIC retires hardware/process/DMA and IRQ authority.
A bounded vector-66 APIC/PBA quiet fence precedes one authorized restart,
fresh signed ELF load PID1108, new generation-2 context/IRTE/capability
and scheduler readmission. The unchanged network service rejects its
original IPC route, queries replacement device info, and allows the
client to complete the original UDP/ICMP exchange and disk commit.
Replacement driver rejects the old device capability. Both generations
must fully reclaim resources; exact peer identity and primary hardware
binding checks retained. Physical frames may be reused after verified
release; no claim that physical root addresses can never repeat.
65 mandatory VM cases. CPU restart only; secondary DMA restart and
packet traffic inside quarantine remain unqualified. Local Rust/QEMU
not executed. No physical hardware or release claim.

### Staged-table generation repair (during #71)

Both exact-head native continuity/senses jobs failed the earlier
r03-dual-grant format case, before the new NIC restart experiment.
The captured serial traces reach the stage-2 table checkpoint with
primary generation 1, secondary table generation 1, owner 901 holding
32 pages, distinct live mappings, NIC reset and bus mastering disabled,
then panic R04_SECONDARY_TABLE_RETIRE. The host's missing denial
checkpoint error is a consequence of that kernel panic, not a verifier
defect. The device's executed generation remains zero in table-only
staging. The readmission change incorrectly used that value to retire
the already-published generation-one table. Explicitly distinguish
table-only generation 1 from executed generations 1 and 2; generation
2 is allowed only in the bounded restart profile. Continue to require
exact ledger, raw context/IRTE and DMA mapping readback and invalidation
before release. Add a pure mechanism regression covering all three
valid identities and rejected mismatches, including actual ledger
release rejection at generation zero. No acceptance check relaxed.
Original artifacts:
https://github.com/MichaelWave369/PhiKernel/actions/runs/46516136951/artifacts/15424353614
and https://github.com/MichaelWave369/PhiKernel/actions/runs/46516121109/artifacts/15425297052.
All 65 cases require fresh qualification; new restart case not reached
in original failed runs. Local Rust/QEMU not executed.

### Timer-bounded recovery wait repair (during #71)

The staged-table generation repair passed the original 64 real VM cases
in both native workflows; all 34 mechanism tests also passed. Both new
restart captures show a real NIC UD2, requester-48 IRTE retirement,
32 DMA pages and 26 process pages reclaimed, and unchanged primary
storage binding with 13 primary interrupts at the retirement checkpoint.
The client then asserted 5405 before the next APIC tick (tick 3 in PR
run, tick 18 in push run). A fixed 10000-iteration polling loop is not
a timer deadline. Replace it with an atomic test-report request and
scheduler block, a 128-tick client deadline, and wake only on the
generation-two service recovery receipt or timeout. Preserve the
independent 16-tick APIC/PBA quarantine bound, stale-capability tests,
hardware readback, real wire exchange and filesystem commit gates.
Verifier requires exact block/wake identity, elapsed ticks, recovery
before wake, wake before first queue completion, and rejects timeout,
wrong slot, missing or duplicate receipts. The request is still
limited to client slot 2 in the explicit restart profile. No security
check relaxed. Prior captures do not qualify NIC restart.
Artifacts:
https://github.com/MichaelWave369/PhiKernel/actions/runs/46531464823/artifacts/15433236084
and https://github.com/MichaelWave369/PhiKernel/actions/runs/46531458315/artifacts/15433306442.
Fresh exact-head CI required for all 65 gates; local Rust/QEMU not run.

### Secondary DMA fault readmission candidate (post-#71)

#71 exact tested head 9250f4c6bb9dfe220a7bac6c555975e3f2ef67e3
passed all 65 required VM cases (native PR run 46534264657, push run
46534255254); merged main 4d503a8c9d74f480758135f6aa9b1f6b8ff4de36
passed native run 46536437356 and Python run 46536437942.
The new separate format-only r03-dual-nic-dma-restart profile adds the
66th mandatory VM gate. The generation-one NIC initializes and serves
device info, then receives the kernel-origin DMA fault control while
the storage transaction is open. The actual requester-48 fault at the
unmapped test canary is mandatory; the canary remains intact. Retire
generation one, reclaim process and DMA ownership, drain exact matching
fault records, and only then establish the bounded vector-66 quiet
fence. Authenticated PID1108/generation-two readmission and unchanged
service identities are required. Generation two is not given the
test-canary address. Both stale route and device handle denials,
scheduler block/wake, post-restart real UDP/ICMP and disk commit,
full teardown and memory accounting remain mandatory.
The separately verified wire profile permits zero or one exact
60-byte zero-filled QEMU denied-DMA artifact only before the first
valid ARP and after optional startup MLD. No reply and no native
traffic credit for this negative artifact. Keep terminal retirement
artifact placement unchanged. Negative tests reject wrong positions,
nonzero or duplicate frames and incorrect drain ordering. All prior
65 VM cases preserved. Exact-head CI required; local Rust/QEMU not
executed. No physical or release qualification or traffic during
quarantine claim.
