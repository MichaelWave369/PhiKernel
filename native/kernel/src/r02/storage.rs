//! First CONTINUITY vertical: one explicitly attached disposable 32-KiB disk.
//! This driver is trusted kernel code with polling and physical DMA. It is NOT
//! an isolated driver, IOMMU implementation, general filesystem or secure updater.
use crate::{emit, fail, io};
use core::sync::atomic::{fence, Ordering};
use phikernel_native::journal;

#[repr(C, align(4096))]
struct QueueMemory([u8; 32768]);
static mut QUEUE: QueueMemory = QueueMemory([0; 32768]);
#[repr(C, align(16))]
struct Request {
    kind: u32,
    reserved: u32,
    sector: u64,
    data: [u8; 512],
    status: u8,
}
static mut REQUEST: Request = Request {
    kind: 0,
    reserved: 0,
    sector: 0,
    data: [0; 512],
    status: 255,
};
struct Disk {
    port: u16,
    queue: u64,
    size: u16,
    available: u16,
    used: u16,
    operations: u64,
}

unsafe fn pci(device: u8, function: u8, offset: u8) -> u32 {
    unsafe {
        io::out32(
            0xcf8,
            0x80000000 | (device as u32) << 11 | (function as u32) << 8 | (offset as u32 & 252),
        );
        io::in32(0xcfc)
    }
}
unsafe fn read16(address: u64) -> u16 {
    unsafe { (address as *const u16).read_volatile() }
}
unsafe fn put16(address: u64, value: u16) {
    unsafe {
        (address as *mut u16).write_volatile(value);
    }
}
unsafe fn descriptor(base: u64, index: u64, address: u64, length: u32, flags: u16, next: u16) {
    unsafe {
        let at = base + index * 16;
        (at as *mut u64).write_volatile(address);
        ((at + 8) as *mut u32).write_volatile(length);
        put16(at + 12, flags);
        put16(at + 14, next);
    }
}
impl Disk {
    fn open() -> Self {
        let mut devices = 0u64;
        // Read-only enumeration of the reference root bus; no arbitrary bridge
        // traversal or physical PCI compatibility is claimed.
        for device in 0..32 {
            for function in 0..8 {
                let id = unsafe { pci(device, function, 0) };
                if id & 65535 != 65535 {
                    devices += 1;
                }
            }
        }
        let id = unsafe { pci(5, 0, 0) };
        if id != 0x10011af4 {
            fail("STORAGE_EXPLICIT_DEVICE_MISSING");
        }
        let bar = unsafe { pci(5, 0, 16) };
        if bar & 1 == 0 || bar & !65535 != 0 || bar & !3 == 0 {
            fail("STORAGE_IO_BAR");
        }
        let port = (bar & !3) as u16;
        let command = unsafe { pci(5, 0, 4) as u16 };
        unsafe {
            io::out32(0xcf8, 0x80002804);
            io::out16(0xcfc, command | 5 | (1 << 10));
            io::out8(port + 18, 0);
        }
        if unsafe { io::in8(port + 18) } != 0 {
            fail("STORAGE_RESET");
        }
        unsafe {
            io::out8(port + 18, 1);
            io::out8(port + 18, 3);
        }
        let features = unsafe { io::in32(port) };
        if features & (1 << 5) != 0 || features & (1 << 9) == 0 {
            fail("STORAGE_WRITABLE_FLUSH_REQUIRED");
        }
        // Legacy split queue, no indirect/event-index/packed/modern features.
        // Accept ANY_LAYOUT if offered, while still using legacy-safe framing.
        unsafe {
            io::out32(port + 4, features & ((1 << 9) | (1 << 27)));
            io::out16(port + 14, 0);
        }
        let size = unsafe { io::in16(port + 12) };
        emit(
            "block_probe",
            format_args!(
                ",\"port\":{},\"queue_size\":{},\"features\":{},\"bar\":{}",
                port, size, features, bar
            ),
        );
        if size < 3 || size > 1024 || !size.is_power_of_two() {
            fail("STORAGE_QUEUE_BOUND");
        }
        let queue = core::ptr::addr_of_mut!(QUEUE) as u64;
        unsafe {
            core::ptr::write_bytes(queue as *mut u8, 0, 32768);
            put16(queue + size as u64 * 16, 1); // suppress IRQ; bounded polling only
            fence(Ordering::SeqCst);
            io::out32(port + 8, (queue >> 12) as u32);
            io::out8(port + 18, 7);
        }
        let capacity =
            || unsafe { io::in32(port + 20) as u64 | (io::in32(port + 24) as u64) << 32 };
        let sectors = capacity();
        if sectors != 64 || capacity() != sectors || unsafe { io::in8(port + 18) } & 0x80 != 0 {
            fail("STORAGE_DISPOSABLE_PROFILE");
        }
        emit("block_device",format_args!(",\"bus\":0,\"device\":5,\"function\":0,\"vendor\":6900,\"device_id\":4097,\"root_bus_functions\":{},\"sectors\":64,\"queue_size\":{},\"flush\":true,\"driver_isolated\":false,\"iommu\":false",devices,size));
        Self {
            port,
            queue,
            size,
            available: 0,
            used: 0,
            operations: 0,
        }
    }
    fn request(&mut self, kind: u32, sector: u64, data: &mut [u8; 512]) -> Result<(), ()> {
        if !matches!(kind, 0 | 1 | 4) || (kind != 4 && !(2..6).contains(&sector)) {
            return Err(());
        }
        let request = core::ptr::addr_of_mut!(REQUEST);
        let available = self.queue + self.size as u64 * 16;
        let used = (available + 6 + self.size as u64 * 2 + 4095) & !4095;
        unsafe {
            core::ptr::addr_of_mut!((*request).kind).write_volatile(kind);
            core::ptr::addr_of_mut!((*request).reserved).write_volatile(0);
            core::ptr::addr_of_mut!((*request).sector).write_volatile(sector);
            core::ptr::addr_of_mut!((*request).status).write_volatile(255);
            let buffer = core::ptr::addr_of_mut!((*request).data).cast::<u8>();
            for (index, byte) in data.iter().enumerate() {
                buffer.add(index).write_volatile(*byte);
            }
            descriptor(
                self.queue,
                0,
                request as u64,
                16,
                1,
                if kind == 4 { 2 } else { 1 },
            );
            descriptor(
                self.queue,
                1,
                core::ptr::addr_of!((*request).data) as u64,
                512,
                if kind == 0 { 3 } else { 1 },
                2,
            );
            descriptor(
                self.queue,
                2,
                core::ptr::addr_of!((*request).status) as u64,
                1,
                2,
                0,
            );
            put16(available + 4 + (self.available % self.size) as u64 * 2, 0);
            fence(Ordering::SeqCst);
            self.available = self.available.wrapping_add(1);
            put16(available + 2, self.available);
            fence(Ordering::SeqCst);
            io::out16(self.port + 16, 0);
            let mut complete = false;
            for _ in 0..2_000_000 {
                if read16(used + 2) == self.used.wrapping_add(1) {
                    complete = true;
                    break;
                }
                core::hint::spin_loop();
            }
            fence(Ordering::SeqCst);
            if !complete
                || ((used + 4 + (self.used % self.size) as u64 * 8) as *const u32).read_volatile()
                    != 0
                || core::ptr::addr_of!((*request).status).read_volatile() != 0
            {
                return Err(());
            }
            self.used = self.used.wrapping_add(1);
            self.operations += 1;
            io::in8(self.port + 19); // acknowledge any legacy ISR status
            if kind == 0 {
                for (index, byte) in data.iter_mut().enumerate() {
                    *byte = buffer.add(index).read_volatile();
                }
            }
        }
        Ok(())
    }
    fn read(&mut self, sector: u64) -> [u8; 512] {
        let mut data = [0; 512];
        self.request(0, sector, &mut data)
            .unwrap_or_else(|_| fail("STORAGE_READ"));
        data
    }
    fn write(&mut self, sector: u64, mut data: [u8; 512]) {
        self.request(1, sector, &mut data)
            .unwrap_or_else(|_| fail("STORAGE_WRITE"));
    }
    fn flush(&mut self) {
        self.request(4, 0, &mut [0; 512])
            .unwrap_or_else(|_| fail("STORAGE_FLUSH"));
    }
    fn shutdown(&self) {
        unsafe {
            io::out8(self.port + 18, 0);
            if io::in8(self.port + 18) != 0 {
                fail("STORAGE_SHUTDOWN");
            }
            let command = pci(5, 0, 4) as u16;
            io::out32(0xcf8, 0x80002804);
            io::out16(0xcfc, command & !4);
            if pci(5, 0, 4) & 4 != 0 || io::in32(self.port + 8) != 0 {
                fail("STORAGE_DMA_RESET_READBACK");
            }
        }
        emit(
            "block_shutdown",
            format_args!(
                ",\"operations\":{},\"reset\":true,\"bus_master_disabled\":true",
                self.operations
            ),
        );
    }
}

pub fn probe() {
    if crate::MODE != "r02-storage" {
        return;
    }
    let mut disk = Disk::open();
    if disk.request(0, 64, &mut [0; 512]).is_ok() || disk.request(1, 0, &mut [0; 512]).is_ok() {
        fail("STORAGE_BOUNDS");
    }
    let d0 = disk.read(2);
    let c0 = disk.read(3);
    let d1 = disk.read(4);
    let c1 = disk.read(5);
    let a = journal::decode(&d0, &c0);
    let b = journal::decode(&d1, &c1);
    let blank = [d0, c0, d1, c1]
        .iter()
        .all(|s| s.iter().all(|&byte| byte == 0));
    let mask = u8::from(a.is_some()) | u8::from(b.is_some()) << 1;
    let generation = a.unwrap_or(0).max(b.unwrap_or(0));
    emit("journal_state",format_args!(",\"valid_mask\":{},\"generation\":{},\"blank\":{},\"bounds_denied\":true,\"authority_restored\":false",mask,generation,blank));
    let (action, next) = if blank {
        ("COMMIT", 1)
    } else if generation == 1 && mask == 1 {
        ("COMMIT", 2)
    } else if generation == 2 && mask == 3 {
        ("PREPARE_ONLY", 3)
    } else if generation == 2 && mask == 2 {
        ("RECOVER", 2)
    } else {
        disk.shutdown();
        fail("STORAGE_NO_VALID_ROOT");
    };
    if action == "COMMIT" || action == "PREPARE_ONLY" {
        let slot = if next & 1 != 0 { 2 } else { 4 };
        let (data, commit) = journal::encode(next);
        disk.write(slot, data);
        disk.flush();
        if action == "COMMIT" {
            disk.write(slot + 1, commit);
            disk.flush();
        }
        if disk.read(slot) != data {
            fail("STORAGE_DATA_READBACK");
        }
        if action == "COMMIT" && disk.read(slot + 1) != commit {
            fail("STORAGE_COMMIT_READBACK");
        }
    }
    emit("journal_action",format_args!(",\"action\":\"{}\",\"generation\":{},\"payload_crc32\":{},\"authority_restored\":false,\"signed_update\":false",action,next,journal::crc32(journal::PAYLOAD)));
    disk.shutdown();
}
