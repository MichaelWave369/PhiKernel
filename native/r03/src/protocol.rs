//! Versioned bounded native service wire protocol. Transport supplies actor identity.
pub const VERSION: u64 = 3;
pub const MAX_MESSAGE: usize = 1024;
pub const PAYLOAD: usize = 512;
pub const USER_BASE: u64 = 0x40_0000;
pub const USER_END: u64 = USER_BASE + 0x100_0000;
pub const STACK_LOW: u64 = USER_BASE + 0x7e_0000;
pub const STACK_TOP: u64 = USER_BASE + 0x7f_0000;
pub const MMIO: u64 = USER_BASE + 0x80_0000;
pub const DMA: u64 = USER_BASE + 0x90_0000;
pub const IOVA: u64 = 0x1000_0000;
pub const DMA_PAGES: usize = 32;

// Syscalls. Unknown numbers are always rejected. These are not Linux numbers.
pub const EXIT: u64 = 0;
pub const YIELD: u64 = 1;
pub const RECEIVE: u64 = 2;
pub const SEND: u64 = 3;
pub const LOOKUP: u64 = 4;
pub const IRQ_WAIT: u64 = 5;
pub const DEVICE: u64 = 6;
pub const INFO: u64 = 7;
pub const REPORT: u64 = 8;
pub const VERIFY_IMAGE: u64 = 9;
pub const AUTHORIZE_UPDATE: u64 = 10;
pub const READ_TICKS: u64 = 11;
pub const BOOT_SOURCE: u64 = 12;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BootSourceRequest {
    pub file: u64,
    pub offset: u64,
    pub buffer: u64,
    pub length: u64,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ImageRequest {
    pub manifest: u64,
    pub image: u64,
    pub length: u64,
    pub ticket: u64,
    pub action: u64,
}

pub const INVALID: i64 = -22;
pub const PERMISSION: i64 = -13;
pub const BAD_HANDLE: i64 = -9;
pub const POINTER: i64 = -14;
pub const EXHAUSTED: i64 = -12;
pub const UNSUPPORTED: i64 = -38;
pub const AGAIN: i64 = -11;
pub const IO_ERROR: i64 = -5;
pub const NOT_FOUND: i64 = -2;
pub const STALE: i64 = -116;
pub const READ_ONLY: i64 = -30;
pub const TIMED_OUT: i64 = -110;

// Opaque service operations; identity is attached by the kernel, never taken
// from caller-selected fields in this message.
pub const BLOCK_READ: u64 = 1;
pub const BLOCK_WRITE: u64 = 2;
pub const BLOCK_FLUSH: u64 = 3;
pub const DRIVER_READY: u64 = 4;
pub const FS_BEGIN: u64 = 16;
pub const FS_COMMIT: u64 = 17;
pub const FS_ABORT: u64 = 18;
pub const FS_MKDIR: u64 = 19;
pub const FS_CREATE: u64 = 20;
pub const FS_OPEN: u64 = 21;
pub const FS_READ: u64 = 22;
pub const FS_WRITE: u64 = 23;
pub const FS_CHMOD: u64 = 24;
pub const FS_REMOVE: u64 = 25;
pub const FS_RENAME: u64 = 26;
pub const FS_STAT: u64 = 27;
pub const FS_LIST: u64 = 28;
pub const FS_TRUNCATE: u64 = 29;
pub const FS_MOUNTED: u64 = 30;
pub const FS_CLOSE: u64 = 31;
pub const NET_FRAME_TX: u64 = 40;
pub const NET_FRAME_RX: u64 = 41;
pub const NET_DEVICE_INFO: u64 = 42;
pub const NET_OPEN: u64 = 48;
pub const NET_SEND: u64 = 49;
pub const NET_RECV: u64 = 50;
pub const NET_CLOSE: u64 = 51;
/// Synchronous echo on an existing live peer socket; not raw ICMP authority.
pub const NET_ECHO: u64 = 52;
pub const PEER_EXIT: u64 = 256;
// Kernel-originated, profile-specific test control; never an application grant.
pub const TEST_NIC_FAULT: u64 = 257;
pub const TEST_NIC_RECOVERED: u64 = 258;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Message {
    pub version: u64,
    pub id: u64,
    pub operation: u64,
    pub argument: [u64; 4],
    pub length: u64,
    pub bytes: [u8; PAYLOAD],
}
impl Message {
    pub const EMPTY: Self = Self {
        version: VERSION,
        id: 0,
        operation: 0,
        argument: [0; 4],
        length: 0,
        bytes: [0; PAYLOAD],
    };
    pub fn valid(&self) -> bool {
        self.version == VERSION && self.length <= PAYLOAD as u64
    }
}
const _: () = assert!(core::mem::size_of::<Message>() <= MAX_MESSAGE);
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Envelope {
    pub sender: u64,
    pub uid: u32,
    pub reserved: u32,
    pub rights: u64,
    pub reply: u64,
    pub message: Message,
}
impl Envelope {
    pub const EMPTY: Self = Self {
        sender: 0,
        uid: 0,
        reserved: 0,
        rights: 0,
        reply: 0,
        message: Message::EMPTY,
    };
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DeviceInfo {
    pub version: u64,
    pub generation: u64,
    pub device: u64,
    pub common: u64,
    pub notify: u64,
    pub isr: u64,
    pub configuration: u64,
    pub notify_multiplier: u64,
    pub dma: u64,
    pub iova: u64,
    pub dma_bytes: u64,
    pub capability: u64,
    pub forbidden_iova: u64,
    pub inject: u64,
}
impl DeviceInfo {
    pub const EMPTY: Self = Self {
        version: 3,
        generation: 0,
        device: 0,
        common: 0,
        notify: 0,
        isr: 0,
        configuration: 0,
        notify_multiplier: 0,
        dma: 0,
        iova: 0,
        dma_bytes: 0,
        capability: 0,
        forbidden_iova: 0,
        inject: 0,
    };
}
