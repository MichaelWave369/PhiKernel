//! Minimal original ABI declarations, transcribed from UEFI 2.11, chapter 7.
//! No firmware implementation or third-party kernel source is incorporated.
use core::ffi::c_void;

pub const SUCCESS: usize = 0;
pub const INVALID_PARAMETER: usize = (1usize << (usize::BITS - 1)) | 2;
pub const SYSTEM_TABLE_SIGNATURE: u64 = 0x5453_5953_2049_4249;
pub const BOOT_SERVICES_SIGNATURE: u64 = 0x5652_4553_544f_4f42;

#[repr(C)]
pub struct TableHeader {
    pub signature: u64,
    pub revision: u32,
    pub header_size: u32,
    pub crc32: u32,
    pub reserved: u32,
}

pub type Handle = *mut c_void;
pub type GetMemoryMap =
    unsafe extern "efiapi" fn(*mut usize, *mut c_void, *mut usize, *mut usize, *mut u32) -> usize;
pub type ExitBootServices = unsafe extern "efiapi" fn(Handle, usize) -> usize;
pub type LocateProtocol = unsafe extern "efiapi" fn(*const Guid, *const c_void, *mut *mut c_void) -> usize;
#[repr(C)]
pub struct Guid { pub a: u32, pub b: u16, pub c: u16, pub d: [u8; 8] }
pub const GOP_GUID: Guid = Guid { a: 0x9042a9de, b: 0x23dc, c: 0x4a38, d: [0x96,0xfb,0x7a,0xde,0xd0,0x80,0x51,0x6a] };
#[repr(C)]
pub struct Gop { pub query_mode: usize, pub set_mode: usize, pub blt: usize, pub mode: *const GopMode }
#[repr(C)]
pub struct GopMode { pub max_mode: u32, pub mode: u32, pub info: *const GopInfo, pub size_of_info: usize, pub framebuffer_base: u64, pub framebuffer_size: usize }
#[repr(C)]
pub struct GopInfo { pub version: u32, pub width: u32, pub height: u32, pub pixel_format: u32, pub pixel_mask: [u32;4], pub stride: u32 }

#[repr(C)]
pub struct BootServices {
    pub header: TableHeader,
    pub before_memory_map: [usize; 4],
    pub get_memory_map: GetMemoryMap,
    pub before_exit: [usize; 21],
    pub exit_boot_services: ExitBootServices,
    pub before_locate_protocol: [usize; 10],
    pub locate_protocol: LocateProtocol,
}

#[repr(C)]
pub struct SystemTable {
    pub header: TableHeader,
    pub firmware_vendor: *const u16,
    pub firmware_revision: u32,
    pub console_in_handle: Handle,
    pub console_in: *mut c_void,
    pub console_out_handle: Handle,
    pub console_out: *mut c_void,
    pub stderr_handle: Handle,
    pub stderr: *mut c_void,
    pub runtime_services: *mut c_void,
    pub boot_services: *mut BootServices,
    pub configuration_table_count: usize,
    pub configuration_table: *mut c_void,
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn x64_firmware_offsets_match_the_specification() {
        assert_eq!(core::mem::size_of::<TableHeader>(), 24);
        assert_eq!(core::mem::offset_of!(SystemTable, boot_services), 96);
        assert_eq!(core::mem::offset_of!(BootServices, get_memory_map), 56);
        assert_eq!(core::mem::offset_of!(BootServices, exit_boot_services), 232);
        assert_eq!(core::mem::offset_of!(BootServices, locate_protocol), 320);
        assert_eq!(core::mem::offset_of!(GopMode, framebuffer_base), 24);
        assert_eq!(core::mem::size_of::<GopInfo>(), 36);
    }
}
