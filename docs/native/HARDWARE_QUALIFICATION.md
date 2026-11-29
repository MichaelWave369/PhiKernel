# Non-destructive hardware qualification gates

This is a future test procedure, not authorization to boot or install on the
operator's workstation. No physical inventory or native hardware test was run.
The current image is QEMU-only: its fw_cfg/debug-exit ports, COM1, fixed xAPIC
profile and inherited firmware stack/GDT are not qualified for arbitrary hardware.

## Current evidence matrix

| Target | Current native status | Next permitted project work |
| --- | --- | --- |
| QEMU x86_64 UEFI / pc-q35-8.2 | EMULATION_VERIFIED for declared bootstrap probes | Repeat exact-source CI and failure tests |
| Intel Core Ultra 9 285K / ASRock Z890-C / 32 GiB | Hardware NOT_STARTED | Prepare a private read-only existing-OS inventory procedure; no native boot yet |
| NVIDIA RTX 5070 12 GiB | Native driver UNSUPPORTED | Specification/license research only; no GPU/DMA grant |
| Physical NVMe storage | Native driver UNSUPPORTED | Design disposable fixture and read-only controller policy; no operator disk access |
| Physical USB, keyboard/mouse, NIC/audio/display | Native drivers UNSUPPORTED | Enumerate required interfaces after service isolation; no compatibility inference from Windows/Linux |
| Generic AMD/other Intel, ARM64, RISC-V | NOT_STARTED | Separate architecture/firmware/driver qualification plans |

## 1. Existing-OS inventory, after explicit operator selection

Use the operator's existing OS tools to record only CPU/firmware mode, board model,
RAM size, controller/vendor/device identifiers and driver versions needed for the
test plan. Do not collect disk contents, product keys, user files, account names,
serial numbers or network credentials. Keep any resulting report private and
separate from public compatibility records. An inventory proves neither native
driver execution nor permission to access a device.

This procedure does not require changing boot order, firmware settings, Secure
Boot, Windows, partitions, bootloaders or installed drivers. No inventory command
is run automatically by this project.

## 2. Native VM qualification before physical consideration

Retain exact source/toolchain/firmware/image hashes and raw logs. Add owned
GDT/TSS/guarded stacks, ring-3 memory/syscall denial, scheduler/task fault
containment, driver/MMIO/DMA isolation, storage corruption/power-loss fixtures and
signed recovery before declaring a physical candidate. A normal boot alone is
insufficient. Validate unsupported CPU/firmware/device paths as explicit refusals.

Remove or explicitly gate QEMU-only port use in a separately reviewed physical
profile. Discover firmware/device resources deterministically rather than assuming
the VM UART/APIC/MMIO layout. A profile cannot gain device authority from detection.

## 3. Separately authorized physical trial

Only after the relevant gates pass and the operator authorizes the exact machine,
image hash, boot method, device scope and recovery procedure may a trial be
considered. Use a designated test machine and disposable media; avoid the primary
workstation initially. No automated installer or raw-disk write is part of this plan.
Do not expose internal data disks to the native candidate. Firmware/NVRAM behavior
must be reviewed separately; removable boot cannot be assumed to leave it unchanged.

Required observations include platform/firmware identity, native entry, interrupt
and exception behavior, actual ring-3 denials, isolated driver operation/restart,
bounded resource exhaustion, clean shutdown and a verified return to the existing
OS. Stop on unexpected writes, corruption, privilege expansion, uncontained task/
driver failure or failed recovery. Preserve the failed attempt and reduce scope;
recovery never recreates expired authority.

## 4. Promotion

Promote only the exact tested device/profile/commit to HARDWARE_VERIFIED. Other
controllers and configurations remain unverified or unsupported. Sustained
storage/network/display/input, signed updates/rollback and independently reviewed
recovery are still required for RELEASE_QUALIFIED or daily-driver consideration.
No hardware or release promotion occurs automatically from a report or CI result.
