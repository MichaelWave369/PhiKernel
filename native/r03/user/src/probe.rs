#![no_std]
#![no_main]
use core::arch::asm;
use phikernel_native_services::{self as u, p};
#[no_mangle]
pub extern "C" fn _start(role: u64) -> ! {
    if role == 6 {
        unsafe {
            asm!("out dx, eax",in("dx")0xcf8u16,in("eax")0x80002804u32,options(nostack));
        }
        u::exit(2)
    }
    if role == 3 {
        u::expect(u::call(p::DEVICE, u64::MAX, 0, 0) == p::BAD_HANDLE, 1);
        u::expect(u::call(p::IRQ_WAIT, u64::MAX, 0, 0) == p::BAD_HANDLE, 2);
        u::expect(u::lookup(0) == Err(p::PERMISSION), 3);
        u::expect(u::call(p::AUTHORIZE_UPDATE, 0, 0, 0) == p::PERMISSION, 5);
        u::call(p::INFO, 15, 0, 0);
        u::expect(u::call(p::BOOT_SOURCE, u64::MAX, 32, 0) == p::PERMISSION, 6);
        if u::info(22) == 1 {
            u::call(p::INFO, 23, 0, 0);
            let cap = u::lookup(1).unwrap_or_else(|_| u::exit(2));
            let mut denied = p::Message::EMPTY;
            denied.id = 0x391;
            denied.operation = p::FS_OPEN;
            denied.argument[0] = 1;
            denied.argument[1] = 100000;
            let name = b"/boot/a/p00";
            denied.length = name.len() as u64;
            denied.bytes[..name.len()].copy_from_slice(name);
            let answer = u::rpc(cap, &denied).unwrap_or_else(|_| u::exit(2));
            u::expect(answer.argument[0] as i64 == p::PERMISSION, 7);
            u::report(0x314, 0, 0);
        }
        let cap = u::lookup(1).unwrap_or_else(|_| u::exit(2));
        let mut m = p::Message::EMPTY;
        m.id = 0x390;
        m.operation = p::FS_OPEN;
        m.argument[0] = 1;
        m.argument[1] = 100000;
        let name = b"/notes/durable.bin";
        m.length = name.len() as u64;
        m.bytes[..name.len()].copy_from_slice(name);
        let reply = u::rpc(cap, &m).unwrap_or_else(|_| u::exit(2));
        u::expect(reply.argument[0] as i64 == p::PERMISSION, 4);
        u::report(0x310, role, 0);
        unsafe {
            let value: u64;
            asm!("mov {}, [{}]",out(reg)value,in(reg)p::MMIO,options(nostack));
            core::hint::black_box(value);
        }
        u::exit(2)
    }
    let mut counter = 0u64;
    for i in 0..5000000u64 {
        counter = counter.wrapping_add(i ^ 0x369);
        core::hint::spin_loop();
    }
    u::report(0x311, role, counter);
    u::exit(0)
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    u::report(0xfff, 0, 0);
    u::exit(2)
}
