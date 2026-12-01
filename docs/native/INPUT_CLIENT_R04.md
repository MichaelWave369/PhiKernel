# CONNECTION — protected ring-3 input candidate

#76 merged f6f592daf8270606878abfbad397dda027bfc9f0, all 70 gates passed. Separate case 71 combines
the fixed IRQ1 reference route and owned R0.2 ring-3 context. Two
distinct original flat application spaces; PID210 has the real
input handle but fails owner validation and actual IN AL,DX with
#GP. PID211 rejects a physical output pointer, then blocks with a
checked one-byte user buffer. Idle receives real vector49 scan pairs;
the IRQ path copies the decoded digit to the waiting user page.
The app requests the glyph using a separate drawing capability,
with exact index and delivered digit verified. Six live host keys
chosen after readiness. Both capabilities revoked, reuse denied,
both process allocations reclaimed, route disabled and full screen
verified. Fixed two-process experimental path, not general input
server, arbitrary keyboard layouts, mouse, compositor or desktop.
Local Rust/QEMU not run. All 70 previous gates mandatory.
