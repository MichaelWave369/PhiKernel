//! Copy a verified-loader handoff while UEFI still owns its protocol interfaces.
use crate::{emit, fail, io};
use core::ffi::c_void;
use phikernel_native::uefi::{self, Handle};
use phikernel_native_r03::boot_contract::Context;
static mut CONTEXT: Option<Context> = None;
#[repr(C)]
struct Guid {
    a: u32,
    b: u16,
    c: u16,
    d: [u8; 8],
}
#[repr(C)]
struct LoadedImage {
    revision: u32,
    parent: Handle,
    table: *mut uefi::SystemTable,
    device: Handle,
    path: *mut c_void,
    reserved: *mut c_void,
    options_size: u32,
    options: *const Context,
    base: *mut c_void,
    size: u64,
    code_type: u32,
    data_type: u32,
    unload: usize,
}
pub fn capture(image: Handle, services: *mut uefi::BootServices) {
    let required = matches!(
        crate::MODE,
        "r03-kernel-v1" | "r03-kernel-v2" | "r03-boot-recovery"
    );
    if !required {
        return;
    }
    let guid = Guid {
        a: 0x5b1b31a1,
        b: 0x9562,
        c: 0x11d2,
        d: [0x8e, 0x3f, 0, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
    };
    let raw = unsafe { services.cast::<u8>().add(152).cast::<usize>().read() };
    let call: unsafe extern "efiapi" fn(Handle, *const Guid, *mut *mut c_void) -> usize =
        unsafe { core::mem::transmute(raw) };
    let mut pointer = core::ptr::null_mut();
    let result = unsafe { call(image, &guid, &mut pointer) };
    if result != 0 || pointer.is_null() {
        fail("BOOT_CONTEXT_PROTOCOL");
    }
    let loaded = unsafe { &*pointer.cast::<LoadedImage>() };
    if loaded.parent.is_null()
        || loaded.options_size != 128
        || loaded.options.is_null()
        || loaded.options as usize & 7 != 0
    {
        fail("BOOT_CONTEXT_REQUIRED");
    }
    let context = unsafe { loaded.options.read() };
    let text = io::boot_nonce().unwrap();
    let mut nonce = [0; 16];
    for n in 0..16 {
        nonce[n] =
            u8::from_str_radix(core::str::from_utf8(&text[n * 2..n * 2 + 2]).unwrap(), 16).unwrap();
    }
    let epoch = if crate::MODE == "r03-kernel-v1" { 1 } else { 2 };
    context
        .validate(epoch, &nonce, crate::MODE == "r03-boot-recovery")
        .unwrap_or_else(|_| fail("BOOT_CONTEXT_POLICY"));
    unsafe {
        CONTEXT = Some(context);
    }
    emit("boot_context",format_args!(",\"epoch\":{},\"floor\":{},\"readonly\":{},\"purpose\":{},\"copied_before_handoff\":true",context.epoch,context.floor,context.flags==1,context.purpose));
}
pub fn readonly() -> bool {
    unsafe { CONTEXT.is_some_and(|c| c.flags == 1) }
}
pub fn present() -> bool {
    unsafe { core::ptr::addr_of!(CONTEXT).read().is_some() }
}
pub fn epoch() -> u64 {
    unsafe { core::ptr::addr_of!(CONTEXT).read().map_or(0, |c| c.epoch) }
}
const _: () = {
    assert!(core::mem::offset_of!(LoadedImage, options) == 56);
    assert!(core::mem::offset_of!(LoadedImage, base) == 64);
};
