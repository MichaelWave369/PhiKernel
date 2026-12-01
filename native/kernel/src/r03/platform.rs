//! Bounded ACPI discovery from the firmware-provided configuration table.
use crate::{emit, fail};
static mut RSDP: u64 = 0;
pub fn capture(table: *const phikernel_native::uefi::SystemTable) {
    const ACPI2: [u8; 16] = [
        0x71, 0xe8, 0x68, 0x88, 0xf1, 0xe4, 0xd3, 0x11, 0xbc, 0x22, 0, 0x80, 0xc7, 0x3c, 0x88, 0x81,
    ];
    unsafe {
        let count = (*table).configuration_table_count;
        if count > 1024 {
            fail("R03_FIRMWARE_CONFIG_BOUND");
        }
        let base = (*table).configuration_table.cast::<u8>();
        if count != 0 && base.is_null() {
            fail("R03_FIRMWARE_CONFIG_NULL");
        }
        for i in 0..count {
            let p = base.add(i * 24);
            if core::slice::from_raw_parts(p, 16) == ACPI2 {
                RSDP = p.add(16).cast::<u64>().read_unaligned();
                break;
            }
        }
    }
}
fn bytes(address: u64, length: usize) -> &'static [u8] {
    if address < 4096
        || length > 65536
        || address
            .checked_add(length as u64)
            .is_none_or(|e| e >= 1 << 32)
    {
        fail("R03_ACPI_RANGE");
    }
    unsafe { core::slice::from_raw_parts(address as *const u8, length) }
}
fn sum(b: &[u8]) -> u8 {
    b.iter().fold(0u8, |sum, v| sum.wrapping_add(*v))
}
fn table(address: u64) -> &'static [u8] {
    let header = bytes(address, 36);
    let len = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;
    if len < 36 {
        fail("R03_ACPI_LENGTH");
    }
    let data = bytes(address, len);
    if sum(data) != 0 {
        fail("R03_ACPI_CHECKSUM");
    }
    data
}
pub fn dmar() -> u64 {
    let rsdp = unsafe { RSDP };
    if rsdp == 0 {
        fail("R03_ACPI_RSDP_REQUIRED");
    }
    let r = bytes(rsdp, 36);
    if &r[..8] != b"RSD PTR "
        || sum(&r[..20]) != 0
        || r[15] < 2
        || u32::from_le_bytes(r[20..24].try_into().unwrap()) != 36
        || sum(r) != 0
    {
        fail("R03_ACPI_RSDP");
    }
    let xsdt = table(u64::from_le_bytes(r[24..32].try_into().unwrap()));
    if &xsdt[..4] != b"XSDT" || (xsdt.len() - 36) % 8 != 0 {
        fail("R03_ACPI_XSDT");
    }
    for pointer in xsdt[36..].chunks_exact(8) {
        let address = u64::from_le_bytes(pointer.try_into().unwrap());
        let data = table(address);
        emit(
            "r03_acpi_table",
            format_args!(
                ",\"signature\":{},\"address\":{},\"bytes\":{}",
                u32::from_le_bytes(data[..4].try_into().unwrap()),
                address,
                data.len()
            ),
        );
        if &data[..4] != b"DMAR" {
            continue;
        }
        if data.len() < 48 {
            fail("R03_DMAR_LENGTH");
        }
        let dual = if matches!(crate::MODE, "r03-dual-discovery" | "r03-dual-grant" | "r03-dual-execute" | "r03-dual-exchange" | "r03-dual-service" | "r03-dual-nic-retire" | "r03-dual-nic-dma-retire" | "r03-dual-nic-restart" | "r03-dual-nic-dma-restart") {
            Some(phikernel_native_r03::dmar_policy::dual_unit(data)
                .unwrap_or_else(|| fail("R04_DMAR_DUAL_SCOPE_REQUIRED")))
        } else { None };
        let mut at = 48;
        for _ in 0..32 {
            if at == data.len() {
                break;
            }
            if at + 4 > data.len() {
                fail("R03_DMAR_STRUCTURE");
            }
            let kind = u16::from_le_bytes(data[at..at + 2].try_into().unwrap());
            let length = u16::from_le_bytes(data[at + 2..at + 4].try_into().unwrap()) as usize;
            if length < 4 || at + length > data.len() {
                fail("R03_DMAR_STRUCTURE_LENGTH");
            }
            emit(
                "r03_dmar_structure",
                format_args!(
                    ",\"kind\":{},\"bytes\":{},\"flags\":{},\"segment\":{}",
                    kind,
                    length,
                    data.get(at + 4).copied().unwrap_or(0),
                    if length >= 8 {
                        u16::from_le_bytes(data[at + 6..at + 8].try_into().unwrap())
                    } else {
                        65535
                    }
                ),
            );
            if kind == 0 && length >= 16 && data[at + 6..at + 8] == [0, 0] {
                let include_all = data[at + 4] & 1 != 0;
                let mut scoped = false;
                let mut scope = at + 16;
                while scope < at + length {
                    if scope + 6 > at + length {
                        fail("R03_DMAR_SCOPE_HEADER");
                    }
                    let n = data[scope + 1] as usize;
                    if n < 6
                        || (n - 6) % 2 != 0
                        || scope + n > at + length
                        || data[scope + 2..scope + 4] != [0, 0]
                    {
                        fail("R03_DMAR_SCOPE_LENGTH");
                    }
                    emit("r03_dmar_scope",format_args!(",\"kind\":{},\"bytes\":{},\"start_bus\":{},\"device\":{},\"function\":{}",data[scope],n,data[scope+5],if n>=8{data[scope+6]}else{255},if n>=8{data[scope+7]}else{255}));
                    if data[scope] == 1 && n == 8 && data[scope + 5..scope + 8] == [0, 5, 0] {
                        scoped = true;
                    }
                    scope += n;
                }
                if !include_all && !scoped {
                    at += length;
                    continue;
                }
                let base = u64::from_le_bytes(data[at + 8..at + 16].try_into().unwrap());
                if base == 0 || base & 4095 != 0 {
                    fail("R03_DMAR_BASE");
                }
                emit("r03_acpi_dmar",format_args!(",\"table\":{},\"register_base\":{},\"segment\":0,\"include_all\":{},\"device_scoped\":{},\"bdf\":40,\"checksum_valid\":true",address,base,include_all,scoped));
                if let Some(unit) = dual {
                    if unit.base != base || unit.include_all != include_all || unit.primary != scoped {
                        fail("R04_DMAR_DUAL_SCOPE_MISMATCH");
                    }
                    emit("r04_dmar_dual", format_args!(
                        ",\"register_base\":{},\"segment\":0,\"include_all\":{},\"primary_scoped\":{},\"secondary_scoped\":{}",
                        base, unit.include_all, unit.primary, unit.secondary));
                }
                return base;
            }
            at += length;
        }
    }
    fail("R03_DMAR_REQUIRED")
}
