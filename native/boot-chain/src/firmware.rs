//! Original bounded UEFI ABI declarations, from UEFI 2.11 chapters 7/9/13.
use crate::{emit, fail};
use core::ffi::c_void;
use phikernel_native::uefi::{self, Handle, SystemTable};
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Guid {
    a: u32,
    b: u16,
    c: u16,
    d: [u8; 8],
}
pub const LOADED_IMAGE: Guid = Guid {
    a: 0x5b1b31a1,
    b: 0x9562,
    c: 0x11d2,
    d: [0x8e, 0x3f, 0, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
};
const SIMPLE_FS: Guid = Guid {
    a: 0x964e5b22,
    b: 0x6459,
    c: 0x11d2,
    d: [0x8e, 0x39, 0, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
};
const BLOCK_IO: Guid = Guid {
    a: 0x964e5b21,
    b: 0x6459,
    c: 0x11d2,
    d: [0x8e, 0x39, 0, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
};
const DEVICE_PATH: Guid = Guid {
    a: 0x09576e91,
    b: 0x6d3f,
    c: 0x11d2,
    d: [0x8e, 0x39, 0, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
};
#[repr(C)]
pub struct LoadedImage {
    revision: u32,
    parent: Handle,
    table: *mut SystemTable,
    device: Handle,
    file_path: *mut c_void,
    reserved: *mut c_void,
    pub options_size: u32,
    pub options: *mut c_void,
    base: *mut c_void,
    size: u64,
    code_type: u32,
    data_type: u32,
    unload: usize,
}
#[repr(C)]
struct SimpleFs {
    revision: u64,
    open_volume: unsafe extern "efiapi" fn(*mut SimpleFs, *mut *mut File) -> usize,
}
#[repr(C)]
struct File {
    revision: u64,
    open: unsafe extern "efiapi" fn(*mut File, *mut *mut File, *const u16, u64, u64) -> usize,
    close: unsafe extern "efiapi" fn(*mut File) -> usize,
    delete: usize,
    read: unsafe extern "efiapi" fn(*mut File, *mut usize, *mut c_void) -> usize,
}
#[repr(C)]
pub struct BlockMedia {
    id: u32,
    removable: u8,
    present: u8,
    partition: u8,
    readonly: u8,
    caching: u8,
    block_size: u32,
    alignment: u32,
    last: u64,
}
#[repr(C)]
pub struct Block {
    revision: u64,
    media: *const BlockMedia,
    reset: usize,
    read: unsafe extern "efiapi" fn(*mut Block, u32, u64, usize, *mut c_void) -> usize,
    write: usize,
    flush: usize,
}
pub struct Firmware {
    pub image: Handle,
    table: *mut SystemTable,
    services: *mut uefi::BootServices,
}
impl Firmware {
    pub unsafe fn new(image: Handle, table: *mut SystemTable) -> Self {
        if table.is_null() || unsafe { (*table).header.signature } != uefi::SYSTEM_TABLE_SIGNATURE {
            fail("BOOT_SYSTEM_TABLE");
        }
        let services = unsafe { (*table).boot_services };
        if services.is_null()
            || unsafe { (*services).header.signature } != uefi::BOOT_SERVICES_SIGNATURE
            || unsafe { (*services).header.header_size } < 376
        {
            fail("BOOT_FIRMWARE_ABI");
        }
        Self {
            image,
            table,
            services,
        }
    }
    fn function(&self, offset: usize) -> usize {
        unsafe { (self.services.cast::<u8>().add(offset).cast::<usize>()).read() }
    }
    pub fn protocol(&self, handle: Handle, guid: &Guid) -> Result<*mut c_void, usize> {
        let call: unsafe extern "efiapi" fn(Handle, *const Guid, *mut *mut c_void) -> usize =
            unsafe { core::mem::transmute(self.function(152)) };
        let mut p = core::ptr::null_mut();
        let status = unsafe { call(handle, guid, &mut p) };
        if status != 0 || p.is_null() {
            Err(status)
        } else {
            Ok(p)
        }
    }
    pub fn read_file(&self, name: &str, out: &mut [u8]) -> Result<usize, usize> {
        let loaded = self
            .protocol(self.image, &LOADED_IMAGE)?
            .cast::<LoadedImage>();
        let device = unsafe { (*loaded).device };
        let fs = self.protocol(device, &SIMPLE_FS)?.cast::<SimpleFs>();
        let mut root = core::ptr::null_mut();
        let s = unsafe { ((*fs).open_volume)(fs, &mut root) };
        if s != 0 || root.is_null() {
            return Err(s);
        }
        let mut utf = [0u16; 80];
        if name.len() >= 79 || !name.is_ascii() {
            return Err(uefi::INVALID_PARAMETER);
        }
        for (i, b) in name.bytes().enumerate() {
            utf[i] = b as u16;
        }
        let mut file = core::ptr::null_mut();
        let status = unsafe { ((*root).open)(root, &mut file, utf.as_ptr(), 1, 0) };
        if status != 0 || file.is_null() {
            unsafe {
                ((*root).close)(root);
            };
            return Err(status);
        }
        let mut length = out.len();
        let status = unsafe { ((*file).read)(file, &mut length, out.as_mut_ptr().cast()) };
        let mut extra = [0u8; 1];
        let mut count = 1;
        let tail = unsafe { ((*file).read)(file, &mut count, extra.as_mut_ptr().cast()) };
        unsafe {
            ((*file).close)(file);
            ((*root).close)(root);
        }
        if status != 0 || tail != 0 || count != 0 || length > out.len() {
            Err(uefi::INVALID_PARAMETER)
        } else {
            Ok(length)
        }
    }
    fn pci_target(&self, handle: Handle) -> bool {
        let Ok(p) = self.protocol(handle, &DEVICE_PATH) else {
            return false;
        };
        let mut offset = 0;
        let mut pci = 0;
        let mut matches = false;
        for _ in 0..32 {
            if offset + 4 > 256 {
                return false;
            }
            let at = unsafe { p.cast::<u8>().add(offset) };
            let kind = unsafe { at.read() };
            let subtype = unsafe { at.add(1).read() };
            let length =
                unsafe { u16::from_le_bytes([at.add(2).read(), at.add(3).read()]) } as usize;
            if length < 4 || offset + length > 256 {
                return false;
            }
            if kind == 0x7f {
                return subtype == 0xff && length == 4 && pci == 1 && matches;
            }
            if kind == 1 && subtype == 1 {
                if length != 6 {
                    return false;
                }
                pci += 1;
                matches = unsafe { at.add(4).read() == 0 && at.add(5).read() == 5 };
            }
            offset += length;
        }
        false
    }
    pub fn storage(&self) -> Result<*mut Block, usize> {
        let locate: unsafe extern "efiapi" fn(
            u32,
            *const Guid,
            *mut c_void,
            *mut usize,
            *mut *mut Handle,
        ) -> usize = unsafe { core::mem::transmute(self.function(312)) };
        let free: unsafe extern "efiapi" fn(*mut c_void) -> usize =
            unsafe { core::mem::transmute(self.function(72)) };
        let mut count = 0;
        let mut handles = core::ptr::null_mut();
        let status = unsafe {
            locate(
                2,
                &BLOCK_IO,
                core::ptr::null_mut(),
                &mut count,
                &mut handles,
            )
        };
        if status != 0 || count > 64 || handles.is_null() {
            return Err(status);
        }
        let mut found: *mut Block = core::ptr::null_mut();
        for i in 0..count {
            let h = unsafe { handles.add(i).read() };
            let Ok(p) = self.protocol(h, &BLOCK_IO) else {
                continue;
            };
            let block = p.cast::<Block>();
            let m = unsafe { (*block).media };
            if m.is_null() {
                continue;
            }
            let media = unsafe { &*m };
            let target = self.pci_target(h);
            emit(
                "firmware_block",
                format_args!(
                    ",\"block_size\":{},\"last_block\":{},\"partition\":{},\"target_bdf\":{}",
                    media.block_size,
                    media.last,
                    media.partition != 0,
                    target
                ),
            );
            if media.present != 0
                && media.partition == 0
                && media.block_size == 512
                && media.last == 65535
                && media.alignment <= 4096
                && target
            {
                if !found.is_null() {
                    fail("BOOT_AMBIGUOUS_STORAGE");
                }
                found = block;
            }
        }
        unsafe {
            free(handles.cast());
        }
        if found.is_null() {
            Err(uefi::INVALID_PARAMETER)
        } else {
            Ok(found)
        }
    }
    pub fn prepare(
        &self,
        image: &[u8],
        context: &phikernel_native_r03::boot_contract::Context,
    ) -> Handle {
        let load: unsafe extern "efiapi" fn(
            u8,
            Handle,
            *mut c_void,
            *const c_void,
            usize,
            *mut Handle,
        ) -> usize = unsafe { core::mem::transmute(self.function(200)) };
        let allocate: unsafe extern "efiapi" fn(u32, usize, *mut *mut c_void) -> usize =
            unsafe { core::mem::transmute(self.function(64)) };
        let mut child = core::ptr::null_mut();
        let status = unsafe {
            load(
                0,
                self.image,
                core::ptr::null_mut(),
                image.as_ptr().cast(),
                image.len(),
                &mut child,
            )
        };
        if status != 0 || child.is_null() {
            fail("BOOT_LOAD_IMAGE");
        }
        let loaded = self
            .protocol(child, &LOADED_IMAGE)
            .unwrap_or_else(|_| fail("BOOT_CHILD_PROTOCOL"))
            .cast::<LoadedImage>();
        let mut options = core::ptr::null_mut();
        let status = unsafe { allocate(2, core::mem::size_of_val(context), &mut options) };
        if status != 0 || options.is_null() {
            fail("BOOT_CONTEXT_ALLOCATION");
        }
        unsafe {
            options
                .cast::<phikernel_native_r03::boot_contract::Context>()
                .write(*context);
            (*loaded).options = options;
            (*loaded).options_size = core::mem::size_of_val(context) as u32;
        }
        emit(
            "firmware_image_prepared",
            format_args!(
                ",\"epoch\":{},\"context_bytes\":128,\"kernel_started\":false",
                context.epoch
            ),
        );
        child
    }
    pub fn start(
        &self,
        child: Handle,
        context: &phikernel_native_r03::boot_contract::Context,
    ) -> ! {
        let start: unsafe extern "efiapi" fn(Handle, *mut usize, *mut *mut u16) -> usize =
            unsafe { core::mem::transmute(self.function(208)) };
        emit(
            "firmware_start_image",
            format_args!(
                ",\"epoch\":{},\"floor\":{},\"readonly\":{},\"context_bytes\":128",
                context.epoch,
                context.floor,
                context.flags == 1
            ),
        );
        let mut exit_size = 0;
        let mut exit_data = core::ptr::null_mut();
        let result = unsafe { start(child, &mut exit_size, &mut exit_data) };
        emit("kernel_returned", format_args!(",\"status\":{}", result));
        fail("BOOT_KERNEL_RETURNED")
    }
    pub fn read_blocks(&self, block: *mut Block, lba: u64, out: &mut [u8]) -> Result<(), usize> {
        let media = unsafe { &*(*block).media };
        let alignment = media.alignment.max(1) as usize;
        if out.is_empty()
            || out.len() % 512 != 0
            || out.as_ptr() as usize % alignment != 0
            || lba
                .checked_add((out.len() / 512) as u64)
                .is_none_or(|end| end > media.last + 1)
        {
            return Err(uefi::INVALID_PARAMETER);
        }
        let result =
            unsafe { ((*block).read)(block, media.id, lba, out.len(), out.as_mut_ptr().cast()) };
        if result == 0 {
            Ok(())
        } else {
            Err(result)
        }
    }
}
const _: () = {
    assert!(core::mem::offset_of!(LoadedImage, options) == 56);
    assert!(core::mem::offset_of!(LoadedImage, base) == 64);
    assert!(core::mem::offset_of!(BlockMedia, last) == 24);
};
