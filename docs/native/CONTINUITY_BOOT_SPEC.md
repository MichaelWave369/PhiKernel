# CONTINUITY boot-chain extension

This continues the unchanged nine-phase R0.3 mission after the operator supplied
more work time. It builds on published implementation #46 (`faaae85f015ba02975e75b57865720220b691f17`)
and immutable evidence #47. The operator merged #46 and #47 independently;
their implementation and evidence are preserved without rewriting their heads.
The evidence merge targeted the implementation branch after its merge to main,
so this continuation carries the identical archive forward into the main line.

The next gate is authenticated kernel-image replacement, beyond the existing
signed user-application channel. A small separately built UEFI loader verifies
an exact Ed25519-signed kernel image before firmware LoadImage/StartImage. A
separate TPM NV namespace protects the kernel epoch and one-use read-only
rollback authorization. A current UID-0 installer warrant stages bounded image
parts through the existing isolated filesystem; the final signed slot manifest
is published only after all parts commit. Two slots preserve the active image.
No restored filesystem object creates installer or hardware authority.

The implemented architecture and exact bounds are recorded in
[authenticated kernel continuity](AUTHENTICATED_KERNEL_R03.md). The twenty-two-VM
suite supplements all earlier gates; exact published-head CI remains required.

Acceptance requires real independent QEMU boots: authenticated bootstrap,
native staging, updated kernel execution, ordinary-user installation denial,
signature/image tampering rejection, old-disk rollback denial, interrupted
staging and interrupted epoch-advance recovery, independently booted read-only
recovery, explicit read-only rollback authorization and cross-boot ticket replay
rejection. Loader-to-kernel context is copied before ExitBootServices; firmware
stack/descriptors do not become kernel dependencies. The existing fourteen plus
thirteen VM cases, Python functionality and Linux regression gates remain.

The root remains the public development test key and a trusted unchanged loader
under an honest firmware/host. This is not Secure Boot, production key custody,
physical TPM/hardware support or release qualification. Cross-environment bit
identity is a separate unqualified build property; every exact image and recorded
build environment must remain identifiable. No model inference enters privileged
execution. No merge, physical-disk write or bare-metal installation is authorized.
