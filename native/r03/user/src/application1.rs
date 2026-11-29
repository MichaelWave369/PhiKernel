#![no_std]
#![no_main]
use phikernel_native_services as u;
#[no_mangle]
pub extern "C" fn _start(_role: u64) -> ! {
    u::expect(u::info(3) == 1001, 3501);
    u::report(0x350, 1, u::info(2));
    u::exit(0)
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    u::exit(2)
}
