#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

mod arch;
mod io;
mod paging;
mod display;
mod keyboard;
mod pointer;
mod r02;
#[cfg(phikernel_r03)]
mod r03;
use core::{
    arch::{asm, x86_64::__cpuid},
    fmt::{self, Write},
    sync::atomic::{AtomicUsize, Ordering},
};
use phikernel_native::{
    memory::{FramePool, MemoryError, MemoryMap, PAGE_SIZE},
    uefi,
};

const SOURCE: &str = env!("PHI_SOURCE_SHA256");
const COMMIT: &str = env!("PHI_SOURCE_COMMIT");
const MODE: &str = env!("PHI_BOOT_MODE");
static SEQUENCE: AtomicUsize = AtomicUsize::new(0);
// Loader-owned memory remains excluded from the conventional frame pool.
static mut MEMORY_MAP: [u64; 8192] = [0; 8192];

fn emit(event: &str, fields: fmt::Arguments<'_>) {
    let _ = writeln!(
        io::Serial,
        "PHI {{\"schema\":1,\"seq\":{},\"event\":\"{}\"{}}}",
        SEQUENCE.fetch_add(1, Ordering::Relaxed),
        event,
        fields
    );
}

fn fail(code: &str) -> ! {
    emit("panic", format_args!(",\"code\":\"{}\"", code));
    io::exit(0x11)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    fail("RUST_PANIC")
}

#[no_mangle]
pub extern "efiapi" fn efi_main(image: uefi::Handle, table: *mut uefi::SystemTable) -> usize {
    io::init_serial();
    let nonce = io::boot_nonce().unwrap_or_else(|| fail("MISSING_TEST_NONCE"));
    let nonce = core::str::from_utf8(&nonce).unwrap_or_else(|_| fail("INVALID_TEST_NONCE"));
    emit(
        "boot",
        format_args!(
            ",\"source_sha256\":\"{}\",\"commit\":\"{}\",\"mode\":\"{}\",\"nonce\":\"{}\"",
            SOURCE, COMMIT, MODE, nonce
        ),
    );
    // SAFETY: UEFI supplies a valid SystemTable/BootServices until successful exit.
    let services = unsafe {
        if table.is_null() || (*table).header.signature != uefi::SYSTEM_TABLE_SIGNATURE {
            fail("SYSTEM_TABLE");
        }
        let services = (*table).boot_services;
        if services.is_null() || (*services).header.signature != uefi::BOOT_SERVICES_SIGNATURE {
            fail("BOOT_SERVICES_TABLE");
        }
        services
    };
    let framebuffer = if matches!(MODE, "r04-framebuffer" | "r04-display-service" | "r04-keyboard" | "r04-keyboard-irq" | "r04-input-client" | "r04-pointer") { Some(display::capture(services)) } else { None };
    // Copy only function pointers needed for the retry sequence; no later firmware calls.
    let (get_map, exit_boot) =
        unsafe { ((*services).get_memory_map, (*services).exit_boot_services) };
    #[cfg(phikernel_r03)]
    if MODE.starts_with("r03") { r03::platform::capture(table);r03::boot_context::capture(image,services); }
    let mut map_size = 0;
    let mut stride = 0;
    let mut version = 0;
    let mut exited = false;
    for attempt in 0..3 {
        map_size = 8192 * 8;
        let mut key = 0;
        // SAFETY: static loader-owned, aligned 64 KiB buffer and correctly typed output fields.
        let status = unsafe {
            get_map(
                &mut map_size,
                core::ptr::addr_of_mut!(MEMORY_MAP).cast(),
                &mut key,
                &mut stride,
                &mut version,
            )
        };
        if status != uefi::SUCCESS || map_size > 8192 * 8 {
            fail("GET_MEMORY_MAP");
        }
        // Pure validation and port output do not allocate or call firmware services.
        let bytes = unsafe {
            core::slice::from_raw_parts(core::ptr::addr_of!(MEMORY_MAP).cast::<u8>(), map_size)
        };
        let map =
            MemoryMap::new(bytes, stride, version).unwrap_or_else(|_| fail("INVALID_MEMORY_MAP"));
        emit("memory_map", format_args!(",\"descriptors\":{},\"descriptor_size\":{},\"descriptor_version\":{},\"conventional_pages\":{},\"attempt\":{}", map.count(), stride, version, map.conventional_pages(), attempt));
        let used_key = if MODE == "stale-key" && attempt == 0 {
            key.wrapping_add(1)
        } else {
            key
        };
        // SAFETY: current image handle and map key. An invalid key is used only by the explicit negative test.
        let status = unsafe { exit_boot(image, used_key) };
        if status == uefi::SUCCESS {
            // SAFETY: firmware handoff succeeded. No interrupts are admitted before our own IDT exists.
            unsafe {
                asm!("cli", options(nomem, nostack));
            }
            emit(
                "exit_boot_services",
                format_args!(",\"attempt\":{},\"status\":0", attempt),
            );
            exited = true;
            break;
        }
        if status != uefi::INVALID_PARAMETER {
            fail("EXIT_BOOT_SERVICES");
        }
        emit("stale_map_key", format_args!(",\"attempt\":{}", attempt));
        // UEFI permits only GetMemoryMap/ExitBootServices after a failed first exit.
    }
    if !exited {
        fail("EXIT_RETRY_LIMIT");
    }
    // The firmware services pointer is never passed across this boundary.
    let bytes = unsafe {
        core::slice::from_raw_parts(core::ptr::addr_of!(MEMORY_MAP).cast::<u8>(), map_size)
    };
    kernel_entry(MemoryMap::new(bytes, stride, version).unwrap_or_else(|_| fail("HANDOFF_MAP")), framebuffer, nonce.as_bytes())
}

fn kernel_entry(map: MemoryMap<'static>, framebuffer: Option<phikernel_native::framebuffer::Layout>, nonce: &[u8]) -> ! {
    emit(
        "kernel_entry",
        format_args!(",\"firmware_services_available\":false,\"linux_present\":false"),
    );
    // SAFETY: executing x86_64, CPUID is guaranteed; query optional extended leaves only when present.
    let (basic, maximum) = unsafe { (__cpuid(1), __cpuid(0x8000_0000).eax) };
    let extended = if maximum >= 0x8000_0001 {
        unsafe { __cpuid(0x8000_0001).edx }
    } else {
        0
    };
    emit(
        "cpu",
        format_args!(
            ",\"long_mode\":{},\"nx\":{},\"apic\":{}",
            extended & (1 << 29) != 0,
            extended & (1 << 20) != 0,
            basic.edx & (1 << 9) != 0
        ),
    );
    if MODE == "panic" {
        panic!("intentional post-handoff panic");
    }
    if matches!(MODE,"r04-display-service" | "r04-input-client") {
        if extended & (1 << 20) == 0 || basic.edx & (1 << 9) == 0 || basic.edx & (7 << 24) != (7 << 24) { fail("R04_DISPLAY_CPU"); }
        r02::enter_display(map, framebuffer.unwrap_or_else(|| fail("R04_DISPLAY_LAYOUT")), nonce);
    }
    if MODE.starts_with("r02") || MODE.starts_with("r03") {
        if extended & (1 << 20) == 0 || basic.edx & (1 << 9) == 0
            || basic.edx & (7 << 24) != (7 << 24) { fail("R02_CPU_FEATURES"); }
        r02::enter(map);
    }
    frame_probe(map);
    if extended & (1 << 20) == 0 || basic.edx & (1 << 9) == 0 {
        fail("REFERENCE_CPU_FEATURES");
    }
    paging::probe(map, framebuffer.map(|f| f.base));
    arch::timer_probe();
    if let Some(layout) = framebuffer {
        if matches!(MODE,"r04-keyboard" | "r04-keyboard-irq") { keyboard::run(layout,nonce); }
        if MODE=="r04-pointer" {pointer::run(layout,nonce);}
        display::render(layout, nonce);
    }
    emit("ready", format_args!(",\"phase\":\"GENESIS\",\"user_processes\":false,\"hardware_qualified\":false,\"release_qualified\":false"));
    io::exit(0x10)
}

fn frame_probe(map: MemoryMap<'_>) {
    let region = map.pool_region(16).unwrap_or_else(|_| fail("FRAME_REGION"));
    let mut pool = FramePool::<16>::new(region).unwrap_or_else(|_| fail("FRAME_POOL"));
    let first = pool.allocate(1).unwrap();
    // SAFETY: conventional RAM exclusively assigned by this allocator, identity mapped by initial firmware.
    // All test memory is cleared before release; no caller obtains a raw frame from untrusted input.
    unsafe {
        let p = first.address() as *mut u64;
        core::ptr::write_volatile(p, 0x3690_3690_3690_3690);
        if core::ptr::read_volatile(p) != 0x3690_3690_3690_3690 {
            fail("FRAME_READBACK");
        }
        if pool.release(first, 2) != Err(MemoryError::Ownership) {
            fail("OWNER_DENIAL");
        }
        for i in 0..PAGE_SIZE as usize {
            core::ptr::write_volatile((first.address() as *mut u8).add(i), 0);
        }
    }
    pool.release(first, 1).unwrap();
    if pool.release(first, 1) != Err(MemoryError::Stale) {
        fail("DOUBLE_FREE");
    }
    let reused = pool.allocate(1).unwrap();
    if reused.address() != first.address() || pool.validate(first, 1) != Err(MemoryError::Stale) {
        fail("STALE_FRAME");
    }
    // SAFETY: the live reused frame belongs to owner 1 and was wiped before release.
    for i in 0..PAGE_SIZE as usize {
        if unsafe { core::ptr::read_volatile((reused.address() as *const u8).add(i)) } != 0 {
            fail("FRAME_ZEROING");
        }
    }
    for _ in 0..7 {
        pool.allocate(1).unwrap();
    }
    if !matches!(pool.allocate(1), Err(MemoryError::Quota)) {
        fail("QUOTA");
    }
    for _ in 0..8 {
        pool.allocate(2).unwrap();
    }
    if !matches!(pool.allocate(3), Err(MemoryError::Exhausted)) {
        fail("EXHAUSTION");
    }
    emit("frame_probe", format_args!(",\"pages\":16,\"readback\":true,\"zero_on_release\":true,\"ownership_denied\":true,\"double_free_denied\":true,\"stale_handle_denied\":true,\"quota_denied\":true,\"exhaustion_contained\":true,\"process_isolation\":false"));
}
