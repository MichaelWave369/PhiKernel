# CONNECTION — native keyboard visual response candidate

#74 exact head 5d277857b6240c552344806892b0aad7d7751acb merged
3d3af6205bf793df244168f58dc41aa5af12b4cd; native PR 46557233902, native main 46561322851 and Python main
46561322850 passed all 68 gates. New separate r04-keyboard mode adds
case 69. Reuse #73 native VGA/GOP, owned paging and APIC timer probe.
Initialize reference i8042 after firmware exit; translated set 1, IRQs
off, auxiliary disabled. Bound initialization and six make/break pairs
with APIC ticks, reject unsupported bytes, mismatch, timeout and overflow.
QMP captures and verifies the untouched screen, chooses six random
digits after guest readiness, injects actual qcode down/up events,
and checks each guest receipt. Guest displays six digit glyphs derived
only from observed scan codes and verifies readback, disables the
keyboard controller port and stops the timer. Independently verify
the complete final screenshot and original nonce, host event order and
guest digit receipts. Preserve raw before/after PPM and execution
record. All prior 68 gates unchanged. No IRQ-driven keyboard, general
keyboard layout, user-space delivery, physical device, compositor,
desktop or release claim. Local Rust/QEMU not executed.
