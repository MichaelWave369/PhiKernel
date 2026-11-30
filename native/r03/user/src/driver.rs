#![no_std]
#![no_main]
use core::{
    arch::asm,
    sync::atomic::{fence, Ordering},
};
use phikernel_native_services::{self as u, p};
unsafe fn r8(a: u64) -> u8 {
    unsafe { (a as *const u8).read_volatile() }
}
unsafe fn w8(a: u64, v: u8) {
    unsafe {
        (a as *mut u8).write_volatile(v);
    }
}
unsafe fn r16(a: u64) -> u16 {
    unsafe { (a as *const u16).read_volatile() }
}
unsafe fn w16(a: u64, v: u16) {
    unsafe {
        (a as *mut u16).write_volatile(v);
    }
}
unsafe fn r32(a: u64) -> u32 {
    unsafe { (a as *const u32).read_volatile() }
}
unsafe fn w32(a: u64, v: u32) {
    unsafe {
        (a as *mut u32).write_volatile(v);
    }
}
unsafe fn w64(a: u64, v: u64) {
    unsafe {
        (a as *mut u64).write_volatile(v);
    }
}
struct Driver {
    info: p::DeviceInfo,
    size: u16,
    available: u16,
    used: u16,
    readonly: bool,
    sectors: u64,
    operations: u64,
    interrupts: u64,
}
impl Driver {
    fn open() -> Self {
        let cap = u::lookup(0).unwrap_or_else(|_| u::exit(2));
        let mut info = p::DeviceInfo::EMPTY;
        u::expect(
            u::call(
                p::DEVICE,
                cap,
                &mut info as *mut _ as u64,
                core::mem::size_of::<p::DeviceInfo>() as u64,
            ) == 0,
            1,
        );
        let c = info.common;
        unsafe {
            w8(c + 20, 0);
            u::expect(r8(c + 20) == 0, 2);
            w8(c + 20, 1);
            w8(c + 20, 3);
            w32(c, 0);
            let low = r32(c + 4);
            w32(c, 1);
            let high = r32(c + 4);
            u::expect(high & 3 == 3 && low & (1 << 9) != 0, 3);
            w32(c + 8, 0);
            w32(c + 12, low & (1 << 9));
            w32(c + 8, 1);
            w32(c + 12, 3);
            w8(c + 20, 11);
            u::expect(r8(c + 20) & 8 != 0, 4);
            w16(c + 16, 65535);
            w16(c + 22, 0);
            let maximum = r16(c + 24);
            u::expect(maximum >= 8, 5);
            let size = maximum.min(128);
            u::expect(size.is_power_of_two(), 6);
            w16(c + 24, size);
            w16(c + 26, 0);
            u::expect(r16(c + 26) == 0, 7);
            for i in 0..info.dma_bytes {
                w8(info.dma + i, 0);
            }
            w64(c + 32, info.iova);
            w64(c + 40, info.iova + 2048);
            w64(c + 48, info.iova + 4096);
            fence(Ordering::SeqCst);
            w16(c + 28, 1);
            u::expect(r16(c + 28) == 1, 8);
            w8(c + 20, 15);
            let sectors =
                r32(info.configuration) as u64 | ((r32(info.configuration + 4) as u64) << 32);
            u::expect(sectors >= 8192 && sectors <= 131072, 9);
            let readonly = low & (1 << 5) != 0;
            u::report(0x301, info.generation, sectors);
            Self {
                info,
                size,
                available: 0,
                used: 0,
                readonly,
                sectors,
                operations: 0,
                interrupts: 0,
            }
        }
    }
    fn descriptor(&self, index: u64, address: u64, length: u32, flags: u16, next: u16) {
        unsafe {
            let p = self.info.dma + index * 16;
            w64(p, address);
            w32(p + 8, length);
            w16(p + 12, flags);
            w16(p + 14, next);
        }
    }
    fn operation(
        &mut self,
        kind: u32,
        sector: u64,
        data: &mut [u8; 512],
        fault: bool,
    ) -> Result<(), i64> {
        if !matches!(kind, 0 | 1 | 4) || (kind != 4 && sector >= self.sectors) {
            return Err(p::INVALID);
        }
        if kind == 1 && self.readonly {
            return Err(p::READ_ONLY);
        }
        let d = self.info.dma;
        let c = self.info.common;
        let request = d + 8192;
        let buffer = d + 12288;
        let status = d + 9000;
        unsafe {
            w32(request, kind);
            w32(request + 4, 0);
            w64(request + 8, sector);
            w8(status, 255);
            for (i, &v) in data.iter().enumerate() {
                w8(buffer + i as u64, v);
            }
        }
        self.descriptor(
            0,
            self.info.iova + 8192,
            16,
            1,
            if kind == 4 { 2 } else { 1 },
        );
        self.descriptor(
            1,
            if fault {
                self.info.forbidden_iova
            } else {
                self.info.iova + 12288
            },
            512,
            if kind == 0 { 3 } else { 1 },
            2,
        );
        self.descriptor(2, self.info.iova + 9000, 1, 2, 0);
        unsafe {
            w16(d + 2048 + 4 + (self.available % self.size) as u64 * 2, 0);
            fence(Ordering::SeqCst);
            self.available = self.available.wrapping_add(1);
            w16(d + 2050, self.available);
            fence(Ordering::SeqCst);
            let offset = r16(c + 30) as u64 * self.info.notify_multiplier;
            u::expect(offset + 2 <= 4096, 10);
            w16(self.info.notify + offset, 0);
            let mut complete = false;
            for _ in 0..128 {
                let result = u::call(p::IRQ_WAIT, self.info.capability, 0, 0);
                if result < 0 {
                    return Err(result);
                }
                self.interrupts += 1;
                if r16(d + 4098) == self.used.wrapping_add(1) {
                    complete = true;
                    break;
                }
            }
            fence(Ordering::SeqCst);
            if !complete
                || r32(d + 4100 + (self.used % self.size) as u64 * 8) != 0
                || r8(status) != 0
            {
                return Err(p::IO_ERROR);
            }
            self.used = self.used.wrapping_add(1);
            self.operations += 1;
            r8(self.info.isr);
            if kind == 0 {
                for (i, v) in data.iter_mut().enumerate() {
                    *v = r8(buffer + i as u64);
                }
            }
        }
        Ok(())
    }
}
#[no_mangle]
pub extern "C" fn _start(_role: u64) -> ! {
    let mut driver = Driver::open();
    let mut data = [0u8; 512];
    u::expect(driver.operation(0, 0, &mut data, false).is_ok(), 11);
    u::report(0x302, driver.info.generation, driver.interrupts);
    loop {
        let envelope = u::receive();
        let m = envelope.message;
        let dual_fault = driver.info.inject != 0 && u::info(26) != 0;
        if driver.operations >= (if dual_fault { 1 } else { 16 }) && driver.info.inject != 0 {
            // In the combined recovery case the independently scheduled NIC
            // and its service must already be initialized before injection.
            if dual_fault {
                for _ in 0..10000 {
                    if u::info(26) == 2 { break; }
                    u::call(p::YIELD, 0, 0, 0);
                }
                u::expect(u::info(26) == 2, 0x3f1);
            }
            u::report(0x3f0, driver.info.generation, driver.info.inject);
            if driver.info.inject == 1 {
                unsafe {
                    asm!("ud2", options(noreturn));
                }
            }
            let _ = driver.operation(0, 0, &mut [0; 512], true);
            for _ in 0..10000 {
                u::call(p::YIELD, 0, 0, 0);
            }
            u::exit(2);
        }
        // Only the kernel-authorized filesystem service can submit block work.
        if envelope.uid != 0 || envelope.sender != u::info(6) {
            u::reply(&envelope, p::PERMISSION, &[]);
            continue;
        }
        if !m.valid() {
            u::reply(&envelope, p::INVALID, &[]);
            continue;
        }
        let mut bytes = [0; 512];
        let result = match m.operation {
            p::BLOCK_READ => driver.operation(0, m.argument[0], &mut bytes, false),
            p::BLOCK_WRITE => {
                if m.length != 512 {
                    Err(p::INVALID)
                } else {
                    bytes.copy_from_slice(&m.bytes);
                    driver.operation(1, m.argument[0], &mut bytes, false)
                }
            }
            p::BLOCK_FLUSH => driver.operation(4, 0, &mut bytes, false),
            _ => Err(p::UNSUPPORTED),
        };
        match result {
            Ok(()) => u::reply(
                &envelope,
                0,
                if m.operation == p::BLOCK_READ {
                    &bytes
                } else {
                    &[]
                },
            ),
            Err(e) => u::reply(&envelope, e, &[]),
        }
    }
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    u::report(0xfff, 0, 0);
    u::exit(2)
}
