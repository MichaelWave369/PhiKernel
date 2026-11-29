# Native PhiKernel R0.3 bounded references

The separately selected [CONNECTION candidate](../docs/native/CONNECTION_R03.md)
adds an original isolated VirtIO network driver, ARP/static IPv4/UDP service and
loopback program. Its four-case suite requires actual Ethernet captures, CPU/DMA
driver-fault recovery, bounded peer timeout, permissions and complete cleanup.
It supplements all 49 prior VM cases; exact published-head CI remains required.
The one-device network profile does not compose writable storage and networking.

```sh
python native/tools/network_suite.py --out native/out/acceptance-network \
  --qemu /usr/bin/qemu-system-x86_64 --qemu-data /usr/share/qemu \
  --ovmf-code /usr/share/OVMF/OVMF_CODE_4M.fd \
  --ovmf-vars /usr/share/OVMF/OVMF_VARS_4M.fd
```

This requires a clean committed checkout. The peer uses an anonymous socket,
without an external network or host interface. Its generated test inputs remain
distinct from raw guest transmissions. TCP/DNS/DHCP, graphics/input, general
sockets, physical hardware and release qualification remain open.

R0.3 adds original freestanding ELF services, a bounded native filesystem,
ring-3 VirtIO block driver, DMA/interrupt remapping, actual fault/restart tests,
signed application updates and disk-independent virtual-TPM rollback counters.
A separate read-only recovery boot preserves data without restoring grants.
[Architecture](../docs/native/ARCHITECTURE_R03.md) and the
[nine-phase matrix](../docs/native/PROGRESS.md) state the exact tested scope.
The public development signing key is not a production root. The separately
selected [kernel-continuity extension](../docs/native/AUTHENTICATED_KERNEL_R03.md)
adds a signed loader, native installer and independent recovery volume. Its
bounded epoch-1-to-2 transition does not qualify firmware replacement, arbitrary
update cycles, physical hardware or general-purpose/release support.

The additive suite builds both profiles twice and runs thirteen real VMs. Keep
all fourteen earlier VM cases and the Python constitutional regressions:

```sh
python native/tools/r03_suite.py --out native/out/acceptance-r03 --require-clean \
  --qemu /usr/bin/qemu-system-x86_64 --qemu-data /usr/share/qemu \
  --ovmf-code /usr/share/OVMF/OVMF_CODE_4M.fd \
  --ovmf-vars /usr/share/OVMF/OVMF_VARS_4M.fd --swtpm /usr/bin/swtpm
python native/tools/r03_observation.py --suite native/out/acceptance-r03 \
  --output native/out/acceptance-r03/observation-v3.json
```

The additive kernel-continuity suite builds three kernels and the loader twice,
then runs twenty-two actual VMs, preserving per-run full compressed disks. It
also proves a fresh installer can restage a partially committed update. Keep
all fourteen plus thirteen earlier cases:

```sh
python native/tools/boot_suite.py --out native/out/acceptance-boot \
  --qemu /usr/bin/qemu-system-x86_64 --qemu-data /usr/share/qemu \
  --ovmf-code /usr/share/OVMF/OVMF_CODE_4M.fd \
  --ovmf-vars /usr/share/OVMF/OVMF_VARS_4M.fd --swtpm /usr/bin/swtpm
```

This requires a clean committed checkout. The normal FAT volume contains the
loader, signed bootstrap and independently signed recovery; the recovery FAT
contains only the loader and recovery image/manifest. Kernel candidates are
streamed to a currently authorized ring-3 installer through checked bounded
read-only input. All normal persistent writes still occur through native IPC
and the isolated VirtIO driver. The v3 application observation retains its
original closed scope and does not claim this kernel-update capability.

Rust 1.91.1 needs both `x86_64-unknown-uefi` and `x86_64-unknown-none`; the host
signing harness uses cryptography 50.0.0. Checksum-pinned original crate archives
and notices support offline Cargo builds in the separate `native/r03` project.
Every writable data disk is a newly created 32-MiB regular file under native/out.
No physical disk, TPM passthrough, installation or external network is supported.
Raw logs, disk snapshots, source/image identities and SBOMs stay in the suite
output. TPM private state is excluded from public evidence. C-track v3 remains
an unsigned observation with authority NONE and no adapter change.

## Retained R0.2 reference

R0.2 owns its GDT/TSS and guarded stacks, enters eight separately mapped ring-3
contexts, preempts them with xAPIC interrupts, and enforces a bounded syscall,
capability, IPC and shared-memory boundary. It reclaims task resources and also
executes a separate disposable-disk persistence/recovery experiment. See the
[R0.2 architecture contract](../docs/native/ARCHITECTURE_R02.md) and
[nine-phase matrix](../docs/native/PROGRESS.md). These are bounded emulation
results, not hardware or release qualification.

After committing a clean checkout, run the additive R0.2 suite **as well as** the
R0.1 suite below:

```sh
python native/tools/r02_suite.py --out native/out/acceptance-r02 --require-clean \
  --ovmf-code /usr/share/OVMF/OVMF_CODE_4M.fd \
  --ovmf-vars /usr/share/OVMF/OVMF_VARS_4M.fd
python native/tools/export_observation.py --build native/out/acceptance-r02/r02 \
  --execution native/out/acceptance-r02/processes-run \
  --output native/out/acceptance-r02/observation-v2.json
```

This builds four R0.2 profiles twice, executes nine real VMs and independently
replays task scheduling and lifetime evidence. It tests the process profile twice,
additional CPU permission faults, shared-page rights, then storage format, append,
interruption before commit, restart recovery, and corruption rejection. Nineteen
host parser mutations are separately labeled and counted. Actual raw logs, image
identities and captured disk-sector snapshots remain in the output directory.

Only the explicit `r02-storage` profile attaches a writable **new 32-KiB file under
native/out** at PCI 00:05.0. Its trusted kernel driver has no DMA/IOMMU isolation;
the minimal store is not a general filesystem or signed updater. Other profiles
retain read-only boot volumes and no writable storage. All profiles have no NIC.
The v2 exported process observation deliberately excludes storage qualification;
it stays authority NONE and PhiOS displays it as an unsigned, unverified report.

## Retained R0.1 regression profile

Original Rust `no_std` code that boots through UEFI and continues after
`ExitBootServices` without a Linux guest. The current reference is one QEMU TCG
x86_64 CPU, `pc-q35-8.2`, `qemu64`, 128 MiB RAM and OVMF. This is a small kernel
bootstrap and protection experiment, not a desktop or a release image.

The Python constitutional runtime remains under `src/phikernel`. Its Linux
execution path and PhiOS adapter selection are unchanged. Native code imports
none of its implementation internals. See [the mission tracker](../docs/native/PROGRESS.md).

## Prepare a development host

On Ubuntu 24.04, install QEMU/OVMF through the host's normal package procedure,
then install the pinned Rust toolchain:

```sh
sudo apt-get update
sudo apt-get install --no-install-recommends qemu-system-x86 ovmf binutils
rustup toolchain install 1.91.1 --profile minimal --target x86_64-unknown-uefi
```

These commands prepare a development host. They do not install PhiKernel or
modify a bootloader. The build and runner never mount a host disk, pass through
a device, configure host networking or run a physical-hardware installer.

## Build and execute

From the repository root:

```sh
make native-test
python native/tools/build.py --check-reproducible
python native/tools/run.py --build native/out/normal \
  --evidence native/out/first-run \
  --ovmf-code /usr/share/OVMF/OVMF_CODE_4M.fd \
  --ovmf-vars /usr/share/OVMF/OVMF_VARS_4M.fd
```

Every evidence directory must be new. The runner uses only a read-only disposable
boot volume, a fresh copy of firmware variables, no NIC, no monitor, a bounded
timeout and the test exit device. `QEMU` selects the emulator executable;
`QEMU_DATA_DIR` optionally supplies its firmware/ROM directory. Exact binaries,
firmware templates, available ROM files, versions and command line are recorded.

The 16 MiB deterministic FAT16 volume has exactly one executable,
`EFI/BOOT/BOOTX64.EFI`. The image builder/validator admits no extra volume payload.
The native package has zero external Cargo dependencies and no imported host
runtime. Rust core/compiler-builtins linkage inputs and full distribution notices
are preserved in `sbom.json` and `licenses/` beside the image.

## Full reference checks

First commit the candidate. `--require-clean` rejects modified or untracked source:

```sh
python native/tools/suite.py --out native/out/acceptance --require-clean \
  --ovmf-code /usr/share/OVMF/OVMF_CODE_4M.fd \
  --ovmf-vars /usr/share/OVMF/OVMF_VARS_4M.fd
python native/tools/admission.py --suite native/out/acceptance \
  --request native/contribution.json --prior-ledger native/admitted-fingerprints.json
python native/tools/export_observation.py --build native/out/acceptance/normal \
  --execution native/out/acceptance/normal-run --output native/out/acceptance/observation.json
```

The suite builds each of four modes twice in separate target directories and
executes five fresh VMs: normal, stale map key, intentional Rust panic,
unexpected supervisor page fault, and cold restart. It also rejects missing,
stale, simulated, mismatched or over-promoted evidence and a corrupted image.
Raw `serial.log`, stdout/stderr, manifests and `execution.json` remain available
even after a VM rejection. Hashes and a fresh `fw_cfg` nonce correlate this
invocation; they do not attest an untrusted host/compiler/producer.

Normal boot demonstrates actual page-frame read/write/clearing, owner/stale/free
and quota/exhaustion checks; own CR3 roots with distinct test translations; CPU
guard, read-only, NX and null faults; image W^X mappings; and eight real xAPIC
timer interrupts. Fault recovery matches an exact compiled instruction, address,
error code and CPL0. Any unexpected page fault takes the deterministic panic path.

## R0.1 regression profile limits

The following limits describe the preserved `normal`/`stale-key` R0.1 path.
R0.2's implemented mechanisms and remaining gates are specified above and in its
architecture contract; the original default is retained as a regression profile.

- All probes execute at CPL0; there is no user process, syscall or capability IPC.
- Two CR3 roots are a translation test, not demonstrated user-process isolation.
- Physical ownership is a bounded bootstrap pool, not a general memory manager
  or heap. Page tables are not reclaimed. The initial firmware stack/GDT remain
  reserved and referenced; owned GDT/TSS/stacks are the next memory milestone.
- Identity mappings cover four GiB for this VM profile; they are supervisor-only.
  DMA, IOMMU, SMP, calibrated wall time and arbitrary hardware are unsupported.
- The timer wakes one kernel context. There is no preemptive scheduler or fairness proof.
- Firmware loads the boot disk before handoff. Native block I/O, writable storage,
  signed updates, persistence, networking, graphics, ELF/WASM, desktop and inference
  are absent. A cold restart is not persistent recovery or restored authority.
- Secure Boot is not qualified. Images are unsigned research artifacts.
- No physical machine, including the operator's workstation, has been qualified.
  Nothing in this repository provides authorization to install there.

CI uses `ubuntu-24.04`, checks out the exact PR source head, reruns both VM suites
and publishes all research images plus evidence for 30 days. It does not
merge, release or install the kernel.
