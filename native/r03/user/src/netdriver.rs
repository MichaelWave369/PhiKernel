#![no_std]
#![no_main]
//! Original modern VirtIO net split-queue driver. All queue work runs at CPL3.
use core::{
    arch::asm,
    sync::atomic::{fence, Ordering},
};
use phikernel_native_r03::{image_manifest as signed, net};
use phikernel_native_services::{self as u, p};
unsafe fn r8(a: u64) -> u8 {
    unsafe { (a as *const u8).read_volatile() }
}
unsafe fn r16(a: u64) -> u16 {
    unsafe { (a as *const u16).read_volatile() }
}
unsafe fn r32(a: u64) -> u32 {
    unsafe { (a as *const u32).read_volatile() }
}
unsafe fn w8(a: u64, v: u8) {
    unsafe {
        (a as *mut u8).write_volatile(v);
    }
}
unsafe fn w16(a: u64, v: u16) {
    unsafe {
        (a as *mut u16).write_volatile(v);
    }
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
const QUEUE: u16 = 16;
const BUFFER_BYTES: u64 = 2048;
const RX_BEGIN: u64 = 0x8000;
const TX_BEGIN: u64 = RX_BEGIN + QUEUE as u64 * BUFFER_BYTES;
const _: () = {
    assert!(0x6000 <= RX_BEGIN);
    assert!(TX_BEGIN >= RX_BEGIN + QUEUE as u64 * BUFFER_BYTES);
    assert!(TX_BEGIN + BUFFER_BYTES <= p::DMA_PAGES as u64 * 4096);
    assert!(12 + net::FRAME as u64 <= BUFFER_BYTES);
};
struct Driver {
    info: p::DeviceInfo,
    notify: [u64; 2],
    available: [u16; 2],
    used: [u16; 2],
    tx: u64,
    rx: u64,
    dropped: u64,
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
                core::mem::size_of_val(&info) as u64,
            ) == 0,
            5001,
        );
        u::expect(info.dma_bytes == 131072 && info.iova == p::IOVA, 5002);
        if info.device == 48 && info.generation == 2 {
            let mut stale = p::DeviceInfo::EMPTY;
            u::expect(u::call(p::DEVICE, cap - 256, &mut stale as *mut _ as u64,
                core::mem::size_of_val(&stale) as u64) == p::BAD_HANDLE, 5036);
        }
        let mut notify = [0; 2];
        let c = info.common;
        unsafe {
            w8(c + 20, 0);
            u::expect(r8(c + 20) == 0, 5003);
            w8(c + 20, 1);
            w8(c + 20, 3);
            w32(c, 0);
            let low = r32(c + 4);
            w32(c, 1);
            let high = r32(c + 4);
            u::expect(
                low & ((1 << 5) | (1 << 15)) == (1 << 5) | (1 << 15) && high & 3 == 3,
                5004,
            );
            w32(c + 8, 0);
            w32(c + 12, (1 << 5) | (1 << 15));
            w32(c + 8, 1);
            w32(c + 12, 3);
            w8(c + 20, 11);
            u::expect(r8(c + 20) & 8 != 0, 5005);
            w16(c + 16, 65535);
            for n in 0..info.dma_bytes {
                w8(info.dma + n, 0);
            }
            for queue in 0..2u64 {
                w16(c + 22, queue as u16);
                u::expect(r16(c + 24) >= QUEUE, 5006);
                w16(c + 24, QUEUE);
                w16(c + 26, 0);
                u::expect(r16(c + 26) == 0, 5007);
                let offset = queue * 0x3000;
                w64(c + 32, info.iova + offset);
                w64(c + 40, info.iova + offset + 0x1000);
                w64(c + 48, info.iova + offset + 0x2000);
                let at = r16(c + 30) as u64 * info.notify_multiplier;
                u::expect(at + 2 <= 4096, 5008);
                notify[queue as usize] = info.notify + at;
                w16(c + 28, 1);
                u::expect(r16(c + 28) == 1, 5009);
            }
            // Each modern receive buffer includes the full 12-byte net header.
            for n in 0..QUEUE as u64 {
                let at = info.dma + n * 16;
                w64(at, info.iova + RX_BEGIN + n * BUFFER_BYTES);
                w32(at + 8, BUFFER_BYTES as u32);
                w16(at + 12, 2);
                w16(at + 14, 0);
                w16(info.dma + 0x1004 + n * 2, n as u16);
            }
            fence(Ordering::SeqCst);
            w16(info.dma + 0x1002, QUEUE);
            fence(Ordering::SeqCst);
            w8(c + 20, 15);
            w16(notify[0], 0);
            let mut mac = [0; 6];
            let mut stable = false;
            for _ in 0..4 {
                let generation = r8(c + 21);
                for (n, b) in mac.iter_mut().enumerate() {
                    *b = r8(info.configuration + n as u64);
                }
                if generation == r8(c + 21) {
                    stable = true;
                    break;
                }
            }
            u::expect(stable && mac == net::GUEST_MAC, 5010);
        }
        u::report(
            0x401,
            info.generation,
            u64::from_le_bytes([
                net::GUEST_MAC[0],
                net::GUEST_MAC[1],
                net::GUEST_MAC[2],
                net::GUEST_MAC[3],
                net::GUEST_MAC[4],
                net::GUEST_MAC[5],
                0,
                0,
            ]),
        );
        u::report(0x402, info.generation, 2);
        Self {
            info,
            notify,
            available: [QUEUE, 0],
            used: [0; 2],
            tx: 0,
            rx: 0,
            dropped: 0,
        }
    }
    fn wait(&self, deadline: u64) -> Result<(), i64> {
        let r = u::call(p::IRQ_WAIT, self.info.capability, deadline, 0);
        if r < 0 {
            Err(r)
        } else {
            Ok(())
        }
    }
    fn transmit(&mut self, bytes: &[u8], inject: bool) -> Result<(), i64> {
        if !(14..=net::FRAME).contains(&bytes.len()) {
            return Err(p::INVALID);
        }
        let d = self.info.dma;
        let iova = self.info.iova;
        unsafe {
            for n in 0..12 {
                w8(d + TX_BEGIN + n, 0);
            }
            for (n, b) in bytes.iter().enumerate() {
                w8(d + TX_BEGIN + 12 + n as u64, *b);
            }
            w64(
                d + 0x3000,
                if inject {
                    self.info.forbidden_iova
                } else {
                    iova + TX_BEGIN
                },
            );
            w32(d + 0x3008, (12 + bytes.len()) as u32);
            w16(d + 0x300c, 0);
            w16(d + 0x300e, 0);
            w16(d + 0x4004 + (self.available[1] % QUEUE) as u64 * 2, 0);
            self.available[1] = self.available[1].wrapping_add(1);
            fence(Ordering::SeqCst);
            w16(d + 0x4002, self.available[1]);
            fence(Ordering::SeqCst);
            w16(self.notify[1], 1);
        }
        let deadline = u::ticks() + 50;
        loop {
            fence(Ordering::SeqCst);
            let actual = unsafe { r16(d + 0x5002) };
            if actual != self.used[1] {
                u::expect(actual == self.used[1].wrapping_add(1), 5011);
                let at = d + 0x5004 + (self.used[1] % QUEUE) as u64 * 8;
                u::expect(unsafe { r32(at) } == 0, 5012);
                self.used[1] = actual;
                self.tx += 1;
                u::report(0x403, self.tx, self.rx);
                return Ok(());
            }
            self.wait(deadline)?;
        }
    }
    fn receive(&mut self, out: &mut [u8; net::FRAME]) -> Result<usize, i64> {
        let d = self.info.dma;
        let deadline = u::ticks() + 50;
        loop {
            fence(Ordering::SeqCst);
            let actual = unsafe { r16(d + 0x2002) };
            if actual == self.used[0] {
                self.wait(deadline)?;
                continue;
            }
            u::expect(actual.wrapping_sub(self.used[0]) <= QUEUE, 5013);
            let at = d + 0x2004 + (self.used[0] % QUEUE) as u64 * 8;
            let id = unsafe { r32(at) } as usize;
            let length = unsafe { r32(at + 4) } as usize;
            u::expect(
                id < QUEUE as usize && (12..=BUFFER_BYTES as usize).contains(&length),
                5014,
            );
            let data = d + RX_BEGIN + id as u64 * BUFFER_BYTES;
            let packet = length - 12;
            let header = unsafe {
                u64::from_le_bytes([
                    r8(data),
                    r8(data + 1),
                    r8(data + 2),
                    r8(data + 3),
                    r8(data + 4),
                    r8(data + 5),
                    r8(data + 6),
                    r8(data + 7),
                ])
            };
            u::report(
                0x406,
                header,
                ((unsafe { r16(data + 10) } as u64) << 32) | length as u64,
            );
            u::expect(
                unsafe { r8(data) } == 0
                    && unsafe { r8(data + 1) } == 0
                    && unsafe { r16(data + 10) } == 1,
                5015,
            );
            if packet <= net::FRAME {
                for (n, b) in out[..packet].iter_mut().enumerate() {
                    *b = unsafe { r8(data + 12 + n as u64) };
                }
            }
            self.used[0] = self.used[0].wrapping_add(1);
            unsafe {
                w16(
                    d + 0x1004 + (self.available[0] % QUEUE) as u64 * 2,
                    id as u16,
                );
                self.available[0] = self.available[0].wrapping_add(1);
                fence(Ordering::SeqCst);
                w16(d + 0x1002, self.available[0]);
                fence(Ordering::SeqCst);
                w16(self.notify[0], 0);
                r8(self.info.isr);
            }
            self.rx += 1;
            if packet > net::FRAME {
                self.dropped += 1;
                u::report(0x404, self.dropped, packet as u64);
                continue;
            }
            u::report(0x403, self.tx, self.rx);
            return Ok(packet);
        }
    }
}
#[no_mangle]
pub extern "C" fn _start(role: u64) -> ! {
    let mut driver = Driver::open();
    if role == 8 && u::info(25) != 1 {
        u::expect(driver.info.device == 48 && driver.info.generation == 1 && driver.info.inject == 0, 5030);
        let cookie = u::info(1);
        let mut frame = [0u8; 60];
        frame[..6].copy_from_slice(&[2,0,0,0,0,1]);
        frame[6..12].copy_from_slice(&net::GUEST_MAC);
        frame[12..14].copy_from_slice(&[0x88,0xb5]);
        frame[14..26].copy_from_slice(b"PHI-NIC-EXEC");
        frame[26..34].copy_from_slice(&cookie.to_le_bytes());
        u::expect(driver.transmit(&frame, false).is_ok(), 5031);
        u::report(0x4e0, cookie, 60);
        if u::info(24) == 1 {
            let mut incoming = [0u8; net::FRAME];
            let length = driver.receive(&mut incoming).unwrap_or_else(|_| u::exit(2));
            u::expect(length == 60
                && incoming[..6] == net::GUEST_MAC
                && incoming[6..12] == [2,0,0,0,0,1]
                && incoming[12..14] == [0x88,0xb5]
                && &incoming[14..26] == b"PHI-NIC-RESP"
                && incoming[26..34] == cookie.to_le_bytes()
                && incoming[50..60].iter().all(|&v| v == 0), 5032);
            let a = u64::from_le_bytes(incoming[34..42].try_into().unwrap());
            let b = u64::from_le_bytes(incoming[42..50].try_into().unwrap());
            u::report(0x4e1, a, b);
            frame[14..26].copy_from_slice(b"PHI-NIC-ACK!");
            frame[34..50].copy_from_slice(&incoming[34..50]);
            u::expect(driver.transmit(&frame, false).is_ok(), 5033);
            u::report(0x4e2, a, b);
        }
        // Park without exposing a network service or accepting an IPC route.
        let _ = u::receive();
        u::exit(2);
    }
    if driver.info.inject != 0 {
        u::report(0x4f0, driver.info.generation, driver.info.inject);
        if driver.info.inject == 1 {
            unsafe {
                asm!("ud2", options(noreturn));
            }
        }
        let mut frame = [0; net::FRAME];
        let n = net::arp(&mut frame, &net::GUEST_MAC, None, false);
        let _ = driver.transmit(&frame[..n], true);
        u::exit(2);
    }
    loop {
        let e = u::receive();
        let m = e.message;
        if role == 8 && (u::info(27) == 1 || (u::info(28) == 1 && driver.info.generation == 1)) && e.sender == 0 && e.reply == 0
            && m.operation == p::TEST_NIC_FAULT && m.length == 0 {
            let inject = m.argument[0];
            u::expect(matches!(inject, 1 | 2), 5034);
            u::report(0x4f0, driver.info.generation, inject);
            if inject == 1 { unsafe { asm!("ud2", options(noreturn)); } }
            u::expect(driver.info.forbidden_iova != 0, 5035);
            let mut frame = [0; net::FRAME];
            let length = net::arp(&mut frame, &net::GUEST_MAC, None, false);
            // Existing real VirtIO TX fault mechanism. Never accept a
            // completion/timeout as success; only kernel VT-d retirement does.
            let _ = driver.transmit(&frame[..length], true);
            for _ in 0..1000 { u::call(p::YIELD, 0, 0, 0); }
            u::exit(2);
        }
        if e.uid != 0 || e.sender != u::info(6) || e.rights & signed::RAW_NETWORK == 0 {
            u::reply(&e, p::PERMISSION, &[]);
            continue;
        }
        if !m.valid() {
            u::reply(&e, p::INVALID, &[]);
            continue;
        }
        let mut bytes = [0; net::FRAME];
        match m.operation {
            p::NET_DEVICE_INFO if m.length == 0 => u::reply(&e, 0, &net::GUEST_MAC),
            p::NET_FRAME_TX => {
                let result = driver.transmit(&m.bytes[..m.length as usize], false);
                u::reply(&e, result.map_or_else(|v| v, |_| 0), &[]);
            }
            p::NET_FRAME_RX if m.length == 0 => {
                match driver.receive(&mut bytes) {
                    Ok(n) => u::reply(&e, 0, &bytes[..n]),
                    Err(error) => u::reply(&e, error, &[]),
                };
            }
            _ => u::reply(&e, p::INVALID, &[]),
        }
    }
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    u::report(0xfff, 0, 0);
    u::exit(2)
}
