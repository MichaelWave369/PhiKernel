//! QEMU standard VGA GOP capture. All firmware pointers discarded before exit.
use crate::{emit, fail, io};
use phikernel_native::{framebuffer::{self,Layout},uefi};
pub fn capture(services: *mut uefi::BootServices) -> Layout {
    let mut interface = core::ptr::null_mut();
    // Firmware protocol is used only while boot services are valid.
    let result = unsafe { ((*services).locate_protocol)(&uefi::GOP_GUID, core::ptr::null(), &mut interface) };
    if result != uefi::SUCCESS || interface.is_null() { fail("GOP_PROTOCOL"); }
    let gop = unsafe { &*interface.cast::<uefi::Gop>() };
    if gop.mode.is_null() { fail("GOP_MODE"); }
    let mode = unsafe { &*gop.mode };
    if mode.info.is_null() || mode.size_of_info < core::mem::size_of::<uefi::GopInfo>() || mode.mode >= mode.max_mode { fail("GOP_INFO"); }
    let info = unsafe { &*mode.info };
    let l=Layout {base:mode.framebuffer_base,width:info.width,height:info.height,stride:info.stride,bytes:mode.framebuffer_size as u64,pixel_format:info.pixel_format};
    // Fixed QEMU VGA BDF 00:04.0, 16-MiB BAR0. No probing or reprogramming.
    let read = |offset: u32| unsafe { io::out32(0xcf8,0x8000_2000 | offset); io::in32(0xcfc) };
    let bar=read(0x10);
    if !l.valid() || read(0) != 0x1111_1234 || read(4)&2 == 0 || bar&7 != 0 || u64::from(bar & !15) != l.base { fail("GOP_REFERENCE_APERTURE"); }
    l
}
pub fn paint(l: Layout, nonce: &[u8]) {
    if !l.valid() || !framebuffer::valid_nonce(nonce) { fail("FRAMEBUFFER_LAYOUT"); }
    for y in 0..l.height {
        for x in 0..l.width {
            let offset=l.offset(x,y).unwrap_or_else(|| fail("FRAMEBUFFER_BOUNDS"));
            let pixel=l.encode(framebuffer::rgb(x,y,l.width,l.height,nonce));
            // Layout bounds and fixed reference BAR were checked before exit.
            unsafe { core::ptr::write_volatile((l.base+offset as u64) as *mut u32,pixel); }
        }
    }
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    for col in 0..32 { for bit in 0..4 {
        let x=145+col*12; let y=113+bit*12;
        let p=(l.base+l.offset(x,y).unwrap() as u64) as *const u32;
        if unsafe {core::ptr::read_volatile(p)} & 0xffffff != l.encode(framebuffer::rgb(x,y,l.width,l.height,nonce)) { fail("FRAMEBUFFER_READBACK"); }
    }}
}
pub fn ready(l: Layout) -> ! {
    emit("framebuffer_ready",format_args!(",\"base\":{},\"width\":{},\"height\":{},\"stride\":{},\"bytes\":{},\"pixel_format\":{},\"readback\":true,\"owned_cr3\":true,\"firmware_services_available\":false",l.base,l.width,l.height,l.stride,l.bytes,l.pixel_format));
    // Preserve actual visible surface until the host QMP captures it.
    loop { unsafe { core::arch::asm!("cli","hlt",options(nomem,nostack)); } }
}

pub fn render(l: Layout, nonce: &[u8]) -> ! { paint(l,nonce); ready(l) }
