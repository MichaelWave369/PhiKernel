# Native PhiKernel R0.2 reference candidate

R0.2 owns its GDT/TSS and guarded stacks, enters eight separately mapped ring-3
contexts, preempts them with xAPIC interrupts, and enforces a bounded syscall,
capability, IPC and shared-memory boundary. It reclaims task resources and also
executes a separate disposable-disk persistence/recovery experiment. See the
[current architecture contract](../docs/native/ARCHITECTURE_R02.md) and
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
