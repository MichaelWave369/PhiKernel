# R0.3 storage, device and update contracts

This is an additive, explicitly selected x86-64 single-vCPU reference. The
original mission, R0.1/R0.2 modes, tests and permanent evidence remain required.
The implementation is native Rust, with original freestanding ring-3 ELF
programs. No Linux image, host filesystem shim, model or probabilistic policy
executes inside the privileged kernel.

## Processes and storage

Six independently admitted boot processes occupy eight scheduler slots: a
VirtIO block driver, filesystem service, ordinary UID-1001 client, UID-1002
permission probe, compute process and PCI-I/O probe. A seventh process can
execute an authenticated application. Separate CR3 roots, RX/R/NX ELF segments,
guarded stacks and full GPR/legacy FP state surround an `int 0x80` ABI. The
existing R0.2 register-sentinel/fairness suite remains mandatory.

The kernel copies every caller buffer through checked page-table translations.
It supplies IPC sender identity, UID, rights and one-use, expiring reply handles.
Callers cannot choose credentials. Each mailbox holds four messages. A reserved
kernel exit-notification queue preserves descriptor cleanup under backpressure.
Named-service lookup and client completion can block without busy polling.
Accounting reconciles every timer tick with a live PID or idle execution,
including retired driver/application instances. Starvation is bounded at eight
timer ticks for runnable tasks; ticks are not calibrated wall-clock time.

The filesystem service implements general create/open/read/write/truncate,
mkdir/list/stat/chmod/remove/rename and transaction begin/commit/abort requests.
It owns 32 inodes, 32 process-bound descriptors, 48-byte names, 256-byte absolute
paths, depth eight and 32-KiB binary files. Owner/other mode bits enforce file
permissions; groups, hard links, symlinks and POSIX compatibility are absent.
Sparse writes zero gaps, reused inodes retain generation changes, and mode
changes are checked again when a descriptor is used. Transactions bind UUIDs to
the current authenticated UID, one writer PID, 128 operations and a finite TTL.
Replaying a committed transaction does not reapply its writes. Process exit
closes live descriptors and aborts its outstanding transaction.

Two nonoverlapping disk banks hold canonical metadata/file snapshots and a
separately hashed 512-byte commit sector. Commit order is data writes, actual
VirtIO flush, commit-sector write, flush, then readback. A cut after the first
flush leaves the old generation authoritative. Mount checks sizes, SHA-256,
reserved bytes, inode generations, directory ancestry, uniqueness and bounds.
Corruption forces read-only recovery of a surviving root; no valid root causes
fail-closed rejection. Corrupt volumes are never automatically formatted.
This is corruption detection, not encryption or authentication of arbitrary
filesystem data against a malicious host.

## Device ownership and containment

Only modern VirtIO block PCI `00:05.0` (`1af4:1042`) is admitted. PCI configuration
and the MSI-X table remain supervisor-only. A signed binary driver warrant binds
the BDF, vector 65, four specific MMIO pages, 32 DMA pages, 128-KiB IOVA extent,
required VT-d/interrupt remapping and one preauthorized restart. The kernel
checks the warrant before issuing hardware resources. The build emits a public
`driver-capabilities.json` projection of those signed fields.

Actual queue programming, descriptors, device reads/writes/flush and completion
handling run in the ring-3 driver. The filesystem holds a scoped block-service
handle; ordinary programs cannot acquire one. Device interrupts wake the
authorized owner. They are completion hints; queue state must also validate.

Checksum-validated ACPI DMAR locates the reference VT-d unit and its endpoint
scope. A default-deny BDF context maps only the driver's allocated DMA frames at
IOVA `0x10000000`. Interrupt remapping validates requester identity and routes
only the configured vector; compatibility interrupts are disabled. CPU address
space isolation alone is not claimed as DMA isolation.

On driver fault, the kernel masks MSI-X, disables bus mastering, resets the
device with readback, removes its context, drains and invalidates translations,
clears DMA frames and releases user pages. Only a fresh signed admission/PID,
generation and warrant can restart the device. Recovery of disk data restores
none of the old grants. Fault tests inject a real user `UD2` and an actual DMA
request aimed at an unmapped kernel canary. An unrelated compute process and
filesystem client must complete, with all frames returned to baseline. Separate
probes execute unauthorized MMIO reads and PCI configuration-port writes; the
CPU must raise #PF and #GP respectively.

This implementation supports one device function on the configured virtual
root bus. PCIe bridges, arbitrary hardware, hotplug, USB, real devices and an
IOMMU-free driver-isolation profile remain unqualified. QEMU 8.2 CI and a
separately recorded local QEMU version provide virtual compatibility evidence,
not independent physical hardware qualification.

## Authenticated component updates and rollback

Ed25519-dalek 2.2.0 verifies strict, domain-separated signed manifests; SHA-256
binds exact image bytes. Every boot service is authenticated before ELF loading.
The original R0.1/R0.2 Cargo project remains dependency-free. R0.3 has a separate
locked graph, checksum-verified original crate archives, upstream notices and
an expanded build-input SBOM. Offline builds perform no package resolution.

Only the current UPDATE warrant may activate a component. The signed manifest
must select the fixed application channel, UID 1001, read-only filesystem rights
and a bounded static ELF of at most 64 KiB. Unknown rights, malformed pointers,
altered bytes/signatures and skipped security generations are rejected. The
client stages and commits the new file/manifest through filesystem RPC before
requesting activation. Two distinct original application ELFs demonstrate actual
ring-3 execution before and after update, rather than a signature-only test.

TPM 2.0 TIS commands access two non-orderly NV monotonic counters: application
security floor and rollback-ticket usage. Their state lives outside the
filesystem disk. Counter increments require readback before activation. The
kernel never decreases the security floor. An older application requires a
separately signed ticket bound to the current floor, usage, boot challenge,
target epoch/hash and read-only recovery scope. Consuming that ticket advances
the usage counter. Bad signatures, wrong challenges and reuse across fresh VM
boots are rejected. File metadata and restored identity are never credentials.

The selected research root is the **public RFC 8032 development test key**. It
does not establish production key custody. The TPM is swtpm, with a trusted host
and unchanged trusted kernel boot image. Within this application profile, kernel/firmware authenticated
replacement, Secure Boot, measured-boot attestation, resistance to replacing
the virtual TPM/host, and release qualification are absent. Do not generalize
the application-channel floor into whole-system rollback protection.

The additive [authenticated kernel profile](AUTHENTICATED_KERNEL_R03.md) has its
own loader, kernel/recovery channels, NV namespace, copied context, ring-3
installer and twenty-two-case contract. Its bounded kernel update evidence does
not expand this v3 application observation or qualify firmware replacement.

## Independent recovery and evidence

`r03-recovery` builds a separate boot image. It forces the filesystem read-only;
the runner also attaches the data device read-only. It can inspect surviving
data and run an explicitly authorized older application without restoring write
or device authority to that application. It does not depend on boot files in
the damaged data filesystem. It is a reference recovery environment, without
a general shell or a kernel-installation/update utility.

`r03_suite.py` requires thirteen actual QEMU cases: format, independent restart,
interrupted commit, recovery, total-root corruption rejection, separate recovery
boot, CPU driver fault/restart, DMA fault/restart, signed application update,
wrong-challenge rollback rejection, authorized read-only rollback and cross-boot
ticket replay rejection, plus normal-boot old-disk security-floor rejection. It supplements the original fourteen VM cases. Every
run keeps raw serial/stdout/stderr, exact command/source/image/firmware/ROM hashes,
fresh variables, disk snapshots and independently decoded file metadata/hashes.
Private TPM state is not published; public counter responses and state hashes
are retained. Reproducibility compares two independent builds of each image.

The strict verifier rejects unknown events/fields, fake JSON types, stale boot
identity, mismatched executable hashes, missing CPU faults, unaccounted ticks,
expanded device grants, incomplete revocation, leaks and unsupported promotion.
Host codec fixtures are labeled host tests. Serial reports alone do not establish
persistence: an independent decoder checks the actual disk bytes across boots.

The C-track v3 exporter rechecks all thirteen raw logs, clean source, both images
and persistent snapshots. Its public result carries authority NONE and no grants.
The PhiOS reader still reports REPORTED_UNVERIFIED and changes no adapter or
Linux fallback. No R0.3 milestone is promoted until exact published-head CI is
successful; drafts remain drafts and operator merge authorization is separate.
