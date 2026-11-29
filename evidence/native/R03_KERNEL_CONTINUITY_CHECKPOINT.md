# R0.3 kernel continuity checkpoint

Implementation [#48](https://github.com/MichaelWave369/PhiKernel/pull/48) was
operator-merged after four successful workflows at exact published source
`861cb731528e119b37c6954b9b8f7afdc4c8697e`. Its tree is
`a5e3e8485f457780414fbbde232c9ccde6f68ab1`; native source inventory SHA-256 is
`0cc7fa68d0805288f6f24619608816f87b0ac5bee3381e2b03a8ce814b4072a5`.

Twenty-two actual local QEMU executions passed from that clean published source.
CI passed all 49 required VM cases: fourteen retained R0.1/R0.2, thirteen retained
R0.3 storage/driver/application, and twenty-two kernel-continuity cases. The
430 Python regressions and all Rust/host contract checks also passed. The Linux
fallback remains PhiOS main `5070d06f9f05f00a64e94a0543991b7fa84cbd1b`, whose four
associated workflows were revalidated successful. No adapter or C-track schema
was changed by this extension.

[r0.3-kernel-continuity.tar.gz](r0.3-kernel-continuity.tar.gz) preserves 449 files:
byte-preserved raw VM serial/stdout/stderr, each full compressed data disk,
exact commands/builds/source/image/manifest identity, loader, both closed boot
volumes, three kernels, original user ELFs, signatures, upstream notices and
SBOMs. It also retains decoded GitHub job logs, CI job/artifact identity, and the
explicitly labeled parallel host-build failure plus successful isolated rerun.
Every archived file was checked byte for byte against its expanded source.
The external [ledger](r0.3-kernel-continuity-ledger.json) hashes every entry and
the complete deterministic tar/gzip archive:
`dbf24bff71520733189729471fe2c07bc979cf396ce78a2e5c0353930da23b33` (6074825 bytes).
Private TPM state and emulator/firmware binaries are excluded.

Actual independent boots verify authenticated epoch 1 to 2 activation, native
staging, restaging after interruption, recovery after a committed epoch cut,
old-disk/signature/image/malformed-PE rejection, separate read-only recovery,
explicit one-use older-kernel authorization and replay rejection. Application
UPDATE is insufficient for BOOT_INSTALL; read-only recovery and rollback reject
installer admission even when its selector is supplied, and reject application
activation. The kernel copies the handoff before firmware exit and retains
actual CPU privilege, DMA/interrupt and resource-reclamation verification.

Local and CI source inventory hashes match. Each environment passed independent
two-directory rebuilds, but their exact image hashes differ. Local normal FAT is
`54cb36194bb13c4f2adbbc8a47825cdc72b8c0ec4fcaa3fd59eeecba4ea0f37d`; CI normal FAT is
`5f22dd97402fd7a0be86876d2b53bb34861bba54d3b9691bcfce28c60ba57a10`. Cross-environment bit identity remains
unqualified. All exact local images and CI artifact digests are identified.

This snapshot certifies only implementation source #48, not execution of the
later evidence commit. That commit has its own required CI. The original #47
snapshot remains unchanged. The nine-phase matrix and L/N/C separation remain;
a fixed single-device/single-vCPU epoch-1-to-2 workload is not general OS support.
Production keys, firmware replacement, Secure Boot, physical hardware and release
qualification remain absent. No assistant PR merge, physical-disk modification,
bare-metal installation or Daybreak Defense Factory was used.
