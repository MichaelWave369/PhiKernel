# CONNECTION — isolated drawing boundary candidate

Prior #73 is EMULATION_VERIFIED: head 56aeb2a7011d91116130c04b5f21fe67bf080de5,
merged c0f2440cb673f44a337361e2e664d03138206e83. Native PR run 46548421482,
main native run 46552888671, main Python run 46552888688 passed.
Main screenshot artifact 15442605706: 1280x800, SHA256
3f435118f24c2116d4d85d4eb28ede22c7f36b774786d75922ca3b7ad9de281d.

Separate r04-display-service mode (68th VM case): checked GOP handoff,
owned R0.2 GDT/TSS/stacks and process spaces. Fixed VGA BAR remains
supervisor-only, writable, NX and uncached. Two original build-time
flat ring-3 programs have distinct roots. Test adversary receives real
renderer handle but must be rejected by owner-bound capability table,
then incur actual #PF error 7 writing the first framebuffer pixel.
Retire/reclaim it without changing that pixel. Renderer PID201 copies
a 20-byte rectangle command through checked user pointer; reject
physical pointer and overflowing rectangle. One bounded authorized
rectangle is rasterized by kernel and read back. Explicit revoke and
denied reuse, both spaces/capabilities reclaim to baseline. Timer
bound 128 ticks. Independent QMP screenshot includes original fresh
nonce and exactly the authorized rectangle. Retain all previous 67 gates.

Minimal ring-3 command client and supervisor raster boundary, not signed
general display server, general compositor, GPU acceleration, input,
desktop, physical or release qualification. Local Rust/QEMU not executed.
No automatic merge or Defense Factory. Reproduce:
python3 native/tools/framebuffer_suite.py --display-service --out native/out/display-service
with the same OVMF code and vars flags as the first-pixels suite.
