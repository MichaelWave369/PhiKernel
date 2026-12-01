//! R0.2 reference profile. Original R0.1 modes remain explicit regression paths.
pub(crate) mod arch;
mod memory;
mod runtime;
mod display_runtime;
mod input_runtime;
mod storage;
use crate::{emit, fail};
use core::{arch::asm, mem::MaybeUninit};
use phikernel_native::memory::MemoryMap;

static mut BOOT_MAP: Option<MemoryMap<'static>> = None;
static mut MEMORY: MaybeUninit<memory::Memory> = MaybeUninit::uninit();
static mut RUNTIME: MaybeUninit<runtime::Runtime> = MaybeUninit::uninit();
static mut RUNNING: bool = false;

pub fn enter_display(map: MemoryMap<'static>, layout: phikernel_native::framebuffer::Layout, nonce: &[u8]) -> ! {
    if crate::MODE=="r04-input-client" {input_runtime::capture(layout,nonce);} else {display_runtime::capture(layout,nonce);}
    enter(map)
}

pub fn enter(map: MemoryMap<'static>) -> ! {
    unsafe {
        core::ptr::addr_of_mut!(BOOT_MAP).write(Some(map));
    }
    arch::setup();
    unsafe {
        arch::phi2_switch_boot();
    }
}

#[no_mangle]
extern "efiapi" fn phi2_main_rust() -> ! {
    let map = unsafe { (*core::ptr::addr_of!(BOOT_MAP)).unwrap() };
    if crate::MODE == "r04-display-service" { display_runtime::start(map); }
    if crate::MODE == "r04-input-client" { input_runtime::start(map); }
    #[cfg(phikernel_r03)]
    if crate::MODE.starts_with("r03") { crate::r03::start(map); }
    // SAFETY: CPU0, interrupts disabled; this allocation is initialized exactly once.
    let memory = unsafe {
        let ptr = core::ptr::addr_of_mut!(MEMORY).cast::<memory::Memory>();
        ptr.write(memory::Memory::new(map));
        &mut *ptr
    };
    let guards = arch::guards();
    memory.initialize(&guards);
    arch::activate(memory.root);
    arch::evidence();
    for guard in guards {
        arch::guard_probe(guard);
    }
    let lease = memory.heap_allocate(99, 128).unwrap();
    let ptr = memory.heap_pointer(lease, 99).unwrap();
    unsafe {
        ptr.cast::<u64>().write_volatile(0x369369);
    }
    if unsafe { ptr.cast::<u64>().read_volatile() } != 0x369369 {
        fail("R02_HEAP_READBACK");
    }
    if memory.heap_release(lease, 98).is_ok() {
        fail("R02_HEAP_OWNER");
    }
    memory.heap_release(lease, 99).unwrap();
    if memory.heap_release(lease, 99).is_ok() {
        fail("R02_HEAP_DOUBLE_FREE");
    }
    let again = memory.heap_allocate(99, 128).unwrap();
    if memory.heap_pointer(lease, 99).is_ok() {
        fail("R02_HEAP_STALE");
    }
    let p = memory.heap_pointer(again, 99).unwrap();
    for i in 0..256 {
        if unsafe { p.add(i).read_volatile() } != 0 {
            fail("R02_HEAP_WIPE");
        }
    }
    memory.heap_release(again, 99).unwrap();
    let mut all = [None; 128];
    for slot in &mut all {
        *slot = Some(memory.heap_allocate(99, 256).unwrap());
    }
    if memory.heap_allocate(99, 1).is_ok() || memory.heap_used() != 128 {
        fail("R02_HEAP_EXHAUSTION");
    }
    for lease in all {
        memory.heap_release(lease.unwrap(), 99).unwrap();
    }
    if memory.heap_used() != 0 {
        fail("R02_HEAP_RECLAIM");
    }
    emit("heap_probe",format_args!(",\"slabs\":128,\"slab_bytes\":256,\"reclaimed\":true,\"zeroed\":true,\"owner_denied\":true,\"stale_denied\":true,\"exhaustion_denied\":true"));
    let runtime = unsafe {
        let ptr = core::ptr::addr_of_mut!(RUNTIME).cast::<runtime::Runtime>();
        ptr.write(runtime::Runtime::new(core::ptr::read(memory)));
        &mut *ptr
    };
    runtime.initialize();
    let next = runtime.dispatch(None, "start");
    unsafe {
        RUNNING = true;
    }
    arch::start_timer();
    unsafe {
        arch::phi2_launch(next);
    }
}

#[no_mangle]
extern "efiapi" fn phi2_trap_rust(frame: *mut arch::Frame, root: u64) -> *const arch::Return {
    let frame = unsafe { &mut *frame };
    let address: u64;
    unsafe {
        asm!("mov {}, cr2",out(reg)address,options(nomem,nostack));
    }
    if frame.cs & 3 == 0 && arch::kernel_fault(frame, address) {
        return arch::return_to(
            frame,
            unsafe { arch::PHI2_KERNEL_ROOT },
            core::ptr::addr_of!(arch::PHI2_FX),
        );
    }
    #[cfg(phikernel_r03)]
    if crate::MODE.starts_with("r03") { return crate::r03::trap(frame,root,address); }
    if crate::MODE == "r04-display-service" { return display_runtime::trap(frame,root,address); }
    if crate::MODE == "r04-input-client" { return input_runtime::trap(frame,root); }
    if unsafe { RUNNING } {
        let runtime = unsafe { &mut *core::ptr::addr_of_mut!(RUNTIME).cast::<runtime::Runtime>() };
        return runtime.trap(frame, root, address);
    }
    emit(
        "r02_unexpected",
        format_args!(
            ",\"vector\":{},\"error\":{},\"rip\":{},\"cs\":{},\"address\":{}",
            frame.vector, frame.error, frame.rip, frame.cs, address
        ),
    );
    fail("R02_UNEXPECTED_TRAP")
}
