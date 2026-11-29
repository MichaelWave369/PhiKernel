#![no_std]
#![no_main]
//! Current, separately admitted UID-0 installer; never reconstructed from disk.
use phikernel_native_r03::{boot_contract as boot, image_manifest as signed};
use phikernel_native_services::{self as u, p};
use sha2::{Digest, Sha256};
static mut REQUEST: u64 = 0x4000;
static mut PART: [u8; boot::PART_BYTES] = [0; boot::PART_BYTES];
fn request(cap: u64, operation: u64, args: [u64; 4], bytes: &[u8]) -> p::Message {
    let mut m = p::Message::EMPTY;
    unsafe {
        REQUEST += 1;
        m.id = REQUEST;
    }
    m.operation = operation;
    m.argument = args;
    m.length = bytes.len() as u64;
    m.bytes[..bytes.len()].copy_from_slice(bytes);
    u::rpc(cap, &m).unwrap_or_else(|_| u::exit(2))
}
fn ok(cap: u64, op: u64, args: [u64; 4], bytes: &[u8]) -> p::Message {
    let m = request(cap, op, args, bytes);
    u::expect(m.argument[0] as i64 >= 0, op + 4000);
    m
}
fn source(file: u64, offset: usize, out: &mut [u8]) -> i64 {
    let r = p::BootSourceRequest {
        file,
        offset: offset as u64,
        buffer: if out.is_empty() {
            0
        } else {
            out.as_mut_ptr() as u64
        },
        length: out.len() as u64,
    };
    u::call(
        p::BOOT_SOURCE,
        &r as *const _ as u64,
        core::mem::size_of_val(&r) as u64,
        0,
    )
}
fn begin(cap: u64, epoch: u64, part: u32) -> [u8; 16] {
    let mut id = [0; 16];
    id[..8].copy_from_slice(&epoch.to_le_bytes());
    id[8..12].copy_from_slice(&part.to_le_bytes());
    id[12..].copy_from_slice(&(u::info(1) as u32).to_le_bytes());
    ok(cap, p::FS_BEGIN, [0; 4], &id);
    id
}
fn directory(cap: u64, path: &[u8]) {
    let m = request(cap, p::FS_MKDIR, [0o700, 0, 0, 0], path);
    u::expect(
        m.argument[0] as i64 >= 0 || m.argument[0] as i64 == -17,
        4100,
    );
    let s = ok(cap, p::FS_STAT, [0; 4], path);
    u::expect(
        s.length == 32
            && u32::from_le_bytes(s.bytes[..4].try_into().unwrap()) == 0
            && u16::from_le_bytes(s.bytes[4..6].try_into().unwrap()) == 0o700
            && s.bytes[6] == 1,
        4101,
    );
}
fn write_file(cap: u64, path: &[u8], bytes: &[u8]) {
    let create = request(cap, p::FS_CREATE, [0o600, 0, 0, 0], path);
    u::expect(
        create.argument[0] as i64 >= 0 || create.argument[0] as i64 == -17,
        4102,
    );
    let s = ok(cap, p::FS_STAT, [0; 4], path);
    u::expect(
        u32::from_le_bytes(s.bytes[..4].try_into().unwrap()) == 0
            && u16::from_le_bytes(s.bytes[4..6].try_into().unwrap()) == 0o600,
        4103,
    );
    let h = ok(cap, p::FS_OPEN, [3, 100000, 0, 0], path).argument[0];
    ok(cap, p::FS_TRUNCATE, [h, 0, 0, 0], &[]);
    for (n, part) in bytes.chunks(512).enumerate() {
        ok(cap, p::FS_WRITE, [h, (n * 512) as u64, 0, 0], part);
    }
    ok(cap, p::FS_CLOSE, [h, 0, 0, 0], &[]);
}
#[no_mangle]
pub extern "C" fn _start(role: u64) -> ! {
    u::expect(
        role == 7 && u::info(3) == 0 && u::info(19) == 1 && u::info(22) == 1 && u::info(10) == 0,
        4110,
    );
    u::call(p::INFO, 15, 0, 0);
    let cap = u::lookup(1).unwrap_or_else(|_| u::exit(2));
    let length = source(0, 0, &mut []) as usize;
    let mut raw = [0; 192];
    u::expect(source(1, 0, &mut raw) == 192, 4111);
    let m =
        signed::authenticate_header(&raw, &signed::DEVELOPMENT_ROOT).unwrap_or_else(|_| u::exit(2));
    let current = u::info(20);
    u::expect(
        m.kind == signed::KERNEL_IMAGE
            && m.uid == 0
            && m.rights == 0
            && m.identity == boot::kernel_channel()
            && m.epoch == current + 1
            && length == m.length
            && length <= boot::MAX_KERNEL_IMAGE,
        4112,
    );
    let bad = p::BootSourceRequest {
        file: 2,
        offset: 0,
        buffer: 0,
        length: 0,
    };
    u::expect(
        u::call(p::BOOT_SOURCE, &bad as *const _ as u64, 32, 0) == p::INVALID,
        4113,
    );
    u::expect(u::call(p::BOOT_SOURCE, u64::MAX, 32, 0) == p::POINTER, 4114);
    let bad_destination = p::BootSourceRequest {
        file: 0,
        offset: 0,
        buffer: u64::MAX,
        length: 1,
    };
    u::expect(
        u::call(p::BOOT_SOURCE, &bad_destination as *const _ as u64, 32, 0) == p::POINTER,
        4119,
    );
    for (offset, length) in [(u64::MAX, 1), (0, 4097)] {
        let bad = p::BootSourceRequest {
            file: 0,
            offset,
            buffer: 0,
            length,
        };
        u::expect(
            u::call(p::BOOT_SOURCE, &bad as *const _ as u64, 32, 0) == p::INVALID,
            4120,
        );
    }
    let slot = if current & 1 == 1 { b'a' } else { b'b' };
    let mut dir = *b"/boot/a";
    dir[6] = slot;
    let mut manifest = *b"/boot/a/manifest";
    manifest[6] = slot;
    let id = begin(cap, m.epoch, u32::MAX);
    directory(cap, b"/boot");
    directory(cap, &dir);
    let removed = request(cap, p::FS_REMOVE, [0; 4], &manifest);
    u::expect(
        removed.argument[0] as i64 == 0 || removed.argument[0] as i64 == p::NOT_FOUND,
        4115,
    );
    ok(cap, p::FS_COMMIT, [0; 4], &id);
    u::report(0x360, m.epoch, length as u64);
    let mut digest = Sha256::new();
    let parts = (length + boot::PART_BYTES - 1) / boot::PART_BYTES;
    for n in 0..parts {
        let start = n * boot::PART_BYTES;
        let count = (length - start).min(boot::PART_BYTES);
        let bytes = unsafe { &mut *core::ptr::addr_of_mut!(PART) };
        for offset in (0..count).step_by(4096) {
            let take = (count - offset).min(4096);
            u::expect(
                source(0, start + offset, &mut bytes[offset..offset + take]) == take as i64,
                4116,
            );
        }
        digest.update(&bytes[..count]);
        let mut path = *b"/boot/a/p00";
        path[6] = slot;
        path[9] = b'0' + (n / 10) as u8;
        path[10] = b'0' + (n % 10) as u8;
        let id = begin(cap, m.epoch, n as u32);
        write_file(cap, &path, &bytes[..count]);
        ok(cap, p::FS_COMMIT, [0; 4], &id);
        u::report(0x362, (n + 1) as u64, m.epoch);
    }
    let calculated: [u8; 32] = digest.finalize().into();
    u::expect(calculated == m.digest, 4117);
    let id = begin(cap, m.epoch, u32::MAX - 1);
    write_file(cap, &manifest, &raw);
    ok(cap, p::FS_COMMIT, [0; 4], &id);
    let h = ok(cap, p::FS_OPEN, [1, 100000, 0, 0], &manifest).argument[0];
    let read = ok(cap, p::FS_READ, [h, 0, 192, 0], &[]);
    u::expect(read.length == 192 && read.bytes[..192] == raw, 4118);
    ok(cap, p::FS_CLOSE, [h, 0, 0, 0], &[]);
    u::report(0x363, m.epoch, length as u64);
    u::exit(0)
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    u::report(0xfff, 7, 0);
    u::exit(2)
}
