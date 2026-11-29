#![no_std]
#![no_main]
use core::arch::asm;
use phikernel_native_services::{self as u, p};
#[no_mangle]
pub extern "C" fn _start(_role: u64) -> ! {
    u::expect(
        u::lookup(0) == Err(p::PERMISSION) && u::lookup(1) == Err(p::PERMISSION),
        5400,
    );
    u::expect(
        u::call(p::DEVICE, u64::MAX, 0, 0) == p::BAD_HANDLE
            && u::call(p::IRQ_WAIT, u64::MAX, 0, 0) == p::BAD_HANDLE,
        5401,
    );
    u::expect(
        u::call(p::AUTHORIZE_UPDATE, 0, 0, 0) == p::PERMISSION
            && u::call(p::BOOT_SOURCE, u64::MAX, 32, 0) == p::PERMISSION,
        5402,
    );
    u::call(p::INFO, 15, 0, 0);
    // Tokens address endpoints; current warrants independently authorize access.
    for target in 0..2u64 {
        let token = ((u::info(1) + u::info(2) * 1024 + if target == 0 { u::info(4) } else { 1 })
            << 8)
            | target;
        let mut m = p::Message::EMPTY;
        m.id = 0x490 + target;
        m.operation = if target == 0 {
            p::NET_DEVICE_INFO
        } else {
            p::NET_OPEN
        };
        u::expect(u::send(token, &m) == Err(p::PERMISSION), 5403 + target);
    }
    u::report(0x410, 1, 0);
    unsafe {
        let value: u64;
        asm!("mov {}, [{}]",out(reg)value,in(reg)p::MMIO,options(nostack));
        core::hint::black_box(value);
    }
    u::exit(2)
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    u::report(0xfff, 3, 0);
    u::exit(2)
}
