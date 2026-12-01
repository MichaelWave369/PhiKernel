# CONNECTION — first native pointer candidate

#77 green and merged fb4baf822590ce85135cdeb801f55e4d26da01e0, 71 mandatory VM gates verified.
New separate case 72 r04-pointer uses bounded PS/2 auxiliary
initialization (device ID 0, no keyboard/IRQ activity), actual
three-byte packets with source/status/sync/sign/overflow checks,
screen-bounded relative motion, button-state and click accounting.
Cursor restores the old background and changes color when pressed;
persistent click indicator changes on release. Fresh post-ready QMP
relative movements and button transitions, five ordered packets,
actual screenshot before input, after every step and final, all
pixels independently verified. Preserve host commands and receipts.
Disable device and auxiliary port, verify configuration, stop timer.
Timer-paced polling is intentionally first; no pointer IRQ, protected
user-space pointer delivery, USB, general mouse devices, compositor,
desktop or physical/release claims. All previous 71 cases retained.
Local Rust/QEMU not run; exact-head CI required.
