# R0.3 authenticated kernel continuity

This extends CONTINUITY #38 within the existing nine-phase mission. The earlier
fourteen VM cases and thirteen-case storage/driver/application profile remain
required. The selected extension adds an original UEFI loader, two original
kernel images, a ring-3 installer and independent recovery. It is a bounded
epoch-1-to-2 reference, using the public development signing root.

## Boot and authority boundary

The trusted unchanged loader reads a signed bootstrap from a read-only FAT16
volume and the highest valid native filesystem snapshot from PCI `00:05.0`.
UEFI Block I/O is used only before kernel handoff. Strict Ed25519 verification
binds the full image SHA-256, kernel channel, epoch, UID 0 and zero runtime
rights. Kernel, recovery and user-application channels are distinct. Bounded
PE32+ validation checks headers, sections, entry, imports and W/X permissions.
UEFI LoadImage and context allocation must succeed before any counter advances.

Kernel-floor NV index `0x0180036b` and rollback-usage index `0x0180036c` use the
existing TPM 2.0 TIS transport. They are separate from application counters
`0x01800369`/`0x0180036a`. Normal activation permits the current epoch or exactly
its successor. Increments require readback before StartImage. Replaying an old
data disk cannot lower the retained floor. A publisher must use a unique image
per epoch; compromised roots and rollback of the host/TPM are outside this proof.

A 128-byte versioned context binds epoch, floor, read-only purpose, image and
manifest digests, and the fresh execution challenge. Kernel entry copies it
before ExitBootServices, then installs its owned GDT/TSS, guarded stacks, page
tables and interrupts. Firmware protocol pointers, stack and descriptor tables
do not become post-handoff kernel dependencies. The loader's pre-handoff device
access is separate from the isolated post-handoff user-driver boundary.

## Native installation and interruption

The current signed installer is separately admitted as UID 0, with filesystem
read/write rights and `BOOT_INSTALL=1024`. The application's `UPDATE=512` warrant
cannot obtain kernel-install input. Admission requires the explicit selector
and a current writable verified-boot context. Restored files, UIDs, descriptors
and old process state cannot admit the installer or recover a hardware grant.

The reference supplies an untrusted candidate through bounded read-only fw_cfg
chunks. The installer verifies the signed successor/channel and streams its
hash. It writes through filesystem IPC and the isolated ring-3 VirtIO driver;
the host does not create normal files or stage the update. Images are at most
320 KiB, split into at most ten 32-KiB files. Each part commits in a bounded
transaction. The final signed manifest commits last, after every part and the
full digest agree. `/boot` and slot directories are UID-0 mode 0700; parts and
manifests are mode 0600. Pointer, destination, length and offset failures are
executed by the actual installer; a separate user attempts denied file access.

The slot names are `/boot/a` and `/boot/b`. The demonstrated transition stages
slot A while the epoch-1 bootstrap remains available. Successors of epoch 2
select the other slot, but a repeated update cycle beyond the two compiled
reference kernels is not qualified. The filesystem remains limited to 32 inodes.

A cut after two committed parts leaves no published manifest. The next VM boots
the old kernel without advancing its floor. A cut after the complete candidate
is accepted and the floor reaches 2, before StartImage, leaves a committed image
that the next VM authenticates and boots. Earlier torn-write and corruption
tests remain mandatory. The cut is a deliberate VM shutdown at the named
boundary, not a claim about arbitrary physical power failures.

## Independent recovery and explicit rollback

The independent recovery FAT volume contains the loader, recovery PE and its
signed manifest. It contains no normal kernel image/manifest and does not
depend on native filesystem boot files. Recovery uses a copied read-only
context, read-only filesystem policy and a read-only backing device. It neither
advances the normal floor nor admits an installer, even if the host supplies
the installer selector. The current application update warrant is also denied.

An older normal kernel additionally requires a 192-byte `PHIKRB04` ticket under
`PHI-KERN-RB-V4`, binding current floor/usage, boot challenge, target epoch/hash
and read-only scope. Success consumes usage once with readback; the floor stays
unchanged. Application-channel tickets, altered signatures, wrong challenges
and cross-VM reuse are rejected. Read-only rollback is not restored authority.

## Evidence and limits

`native/tools/boot_suite.py` adds twenty-two real QEMU processes: bootstrap, restart,
native staging, activation, updated restart, old-disk rejection, slot-signature
and image rejection, bootstrap-signature rejection, independent recovery,
wrong-challenge/bad-signature/application-ticket rejection, authorized rollback,
replay rejection, staging interruption/restart/restaging/activation, activation interruption/restart,
and rejection of a validly signed malformed PE. Host negative fault injections
are labeled and recompute nonsecret filesystem hashes to reach the independent
signature/PE checks. They are not normal guest-created data.

The closed verifier checks loader and kernel sequences, exact source/challenge,
image/manifest identity, counters and ordering. Positive boots additionally
replay the retained ring-3 CPU, IOMMU/interrupt, permission, accounting and cleanup
contract. An installer cut certifies an intentionally incomplete execution.
Independent decoding checks disk bytes and permissions. Per-run full compressed
disks, raw serial/stdout/stderr, commands and firmware/tool hashes are retained.
Private swtpm state is excluded from public artifacts.

Three kernel profiles and the loader build twice in separate directories. Both
boot volumes are deterministic functions of exact payloads. Reproduction is
qualified within the recorded environment; cross-environment bit identity
remains unqualified. All fourteen plus thirteen earlier VM cases, 430 Python
regressions, ten core Rust tests, nine R0.3 Rust tests and nineteen host tests
remain required. Exact published-head CI is a separate promotion gate.

The L-track remains Linux PhiOS. C-track v1/v2/v3 reports its own closed scope as
unverified, authority NONE, no grants. Its v3 application receipt is not
reinterpreted as a kernel-update receipt. This extension is N-track evidence and
changes no adapter or Linux default. Models, databases and probabilistic policy
remain outside privileged execution.

Production key custody, firmware replacement, Secure Boot, measured attestation,
physical TPM/hardware, general recovery utilities, arbitrary kernel compatibility
and release readiness remain unqualified. No merge, physical-disk modification
or bare-metal installation is authorized.
