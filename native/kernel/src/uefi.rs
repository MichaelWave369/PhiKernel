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

#[repr(C)]
pub struct BootServices {
    pub header: TableHeader,
    pub before_memory_map: [usize; 4],
    pub get_memory_map: GetMemoryMap,
    pub before_exit: [usize; 21],
    pub exit_boot_services: ExitBootServices,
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
    }
}
