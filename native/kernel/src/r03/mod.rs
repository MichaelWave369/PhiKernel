mod device;
mod memory;
pub(crate) mod platform;
mod runtime;
mod tpm;
pub(crate) mod boot_context;
use crate::{emit, fail, r02::arch};
use core::mem::MaybeUninit;
use phikernel_native::memory::MemoryMap;
static mut MEMORY: MaybeUninit<memory::Memory> = MaybeUninit::uninit();
static mut RUNTIME: MaybeUninit<runtime::Runtime> = MaybeUninit::uninit();
static mut LIVE: bool = false;
pub fn start(map: MemoryMap<'static>) -> ! {
    let memory = unsafe {
        let p = core::ptr::addr_of_mut!(MEMORY).cast::<memory::Memory>();
        p.write(memory::Memory::new(map));
        &mut *p
    };
    let guards = arch::guards();
    memory.initialize(&guards);
    arch::activate(memory.root);
    arch::evidence();
    for guard in guards {
        arch::guard_probe(guard);
    }
    let physical = platform::dmar();
    let (device, secondary) = device::Device::discover(memory);
    let iommu = device::Iommu::new(memory, physical);
    arch::install_device_irqs();
    let runtime = unsafe {
        let p = core::ptr::addr_of_mut!(RUNTIME).cast::<runtime::Runtime>();
        p.write(runtime::Runtime::new(
            core::ptr::read(memory),
            device,
            secondary,
            iommu,
        ));
        &mut *p
    };
    runtime.initialize();
    let next = runtime.dispatch(None, "start");
    unsafe {
        LIVE = true;
    }
    arch::start_timer();
    arch::timer_interval(1000000);
    unsafe {
        arch::phi2_launch(next);
    }
}
pub fn trap(frame: &arch::Frame, root: u64, address: u64) -> *const arch::Return {
    if !unsafe { LIVE } {
        emit(
            "r03_early_fault",
            format_args!(
                ",\"vector\":{},\"error\":{},\"rip\":{},\"address\":{}",
                frame.vector, frame.error, frame.rip, address
            ),
        );
        fail("R03_EARLY_FAULT");
    }
    unsafe {
        (&mut *core::ptr::addr_of_mut!(RUNTIME).cast::<runtime::Runtime>())
            .trap(frame, root, address)
    }
}
