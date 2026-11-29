#![no_std]
#![no_main]
use phikernel_native_services as u;
#[no_mangle]
pub extern "C" fn _start(_role: u64) -> ! {
    u::expect(u::info(3) == 1001, 3502);
    // Distinct executable behavior, checked by the kernel at its syscall trap.
    let answer = core::hint::black_box(369u64).wrapping_mul(3);
    u::expect(answer == 1107, 3503);
    u::report(0x350, 2, answer);
    u::exit(0)
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    u::exit(2)
}
