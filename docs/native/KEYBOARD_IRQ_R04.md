# CONNECTION — hardware keyboard interrupts (candidate)

#75 is green and merged at da48faa442a08931ab2079254083e44ca3d427db; 69 VM gates verified.
Separate r04-keyboard-irq adds gate 70. Fixed QEMU q35 IOAPIC
24-pin profile: PIC masked, all IOAPIC lines masked, only GSI1
edge/high to LAPIC vector49 opened. Supervisor NX uncached APIC
and IOAPIC mappings. Actual interrupt handler requires local
in-service bit, reads one valid controller byte, performs EOI and
checks ISR cleared. Exactly 12 bytes in bounded acquisition window;
no overwrite. Consumer decodes pairs and paints glyphs. No polled
controller read during acquisition; APIC timer provides deadline.
Mask route, verify no pending/in-service interrupt and exact
consumption, disable controller IRQ, disable scanning and port,
stop timer. Host checks all route/byte/retirement receipts, fresh
post-ready QMP inputs and before/after actual screenshots.
Separate original polling test retained. No ACPI routing discovery,
user-space event delivery, physical hardware or desktop qualification.
Local Rust/QEMU not executed; CI required.
