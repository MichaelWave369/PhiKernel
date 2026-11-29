//! Applications are loaded through the filesystem RPC interface, then copied
//! into a checked kernel request; disk bytes never become credentials.
use super::{ok, open};
use phikernel_native_services::{self as u, p};
static V1: &[u8] = include_bytes!(env!("PHI3_APPLICATION1"));
static V2: &[u8] = include_bytes!(env!("PHI3_APPLICATION2"));
static M1: &[u8] = include_bytes!(env!("PHI3_APPLICATION1_MANIFEST"));
static M2: &[u8] = include_bytes!(env!("PHI3_APPLICATION2_MANIFEST"));
static mut LOADED: [u8; 32768] = [0; 32768];
const PATH: &[u8] = b"/notes/application.elf";
const MANIFEST: &[u8] = b"/notes/application.manifest";
fn write(cap: u64, path: &[u8], bytes: &[u8], create: bool) {
    if create {
        ok(cap, p::FS_CREATE, [0o600, 0, 0, 0], path);
    }
    let handle = open(cap, path, 3, 100000);
    ok(cap, p::FS_TRUNCATE, [handle, 0, 0, 0], &[]);
    for (n, chunk) in bytes.chunks(512).enumerate() {
        ok(cap, p::FS_WRITE, [handle, (n * 512) as u64, 0, 0], chunk);
    }
    ok(cap, p::FS_CLOSE, [handle, 0, 0, 0], &[]);
}
pub fn install_initial(cap: u64) {
    write(cap, PATH, V1, true);
    write(cap, MANIFEST, M1, true);
}
fn load(cap: u64) -> (usize, [u8; 192]) {
    let stat = ok(cap, p::FS_STAT, [0; 4], PATH);
    let length = u64::from_le_bytes(stat.bytes[8..16].try_into().unwrap()) as usize;
    u::expect(length > 0 && length <= 32768, 3600);
    let handle = open(cap, PATH, 1, 100000);
    for offset in (0..length).step_by(512) {
        let n = (length - offset).min(512);
        let data = ok(cap, p::FS_READ, [handle, offset as u64, n as u64, 0], &[]);
        u::expect(data.length == n as u64, 3601);
        unsafe {
            (&mut *core::ptr::addr_of_mut!(LOADED))[offset..offset + n]
                .copy_from_slice(&data.bytes[..n]);
        }
    }
    ok(cap, p::FS_CLOSE, [handle, 0, 0, 0], &[]);
    let handle = open(cap, MANIFEST, 1, 100000);
    let raw = ok(cap, p::FS_READ, [handle, 0, 192, 0], &[]);
    u::expect(raw.length == 192, 3602);
    let mut manifest = [0; 192];
    manifest.copy_from_slice(&raw.bytes[..192]);
    ok(cap, p::FS_CLOSE, [handle, 0, 0, 0], &[]);
    (length, manifest)
}
fn operation(
    number: u64,
    length: usize,
    manifest: &[u8; 192],
    ticket: &[u8; 192],
    action: u64,
) -> i64 {
    let request = p::ImageRequest {
        manifest: manifest.as_ptr() as u64,
        image: core::ptr::addr_of!(LOADED) as u64,
        length: length as u64,
        ticket: ticket.as_ptr() as u64,
        action,
    };
    u::call(
        number,
        &request as *const _ as u64,
        core::mem::size_of_val(&request) as u64,
        0,
    )
}
fn wait(pid: i64) {
    u::expect(pid > 0, 3603);
    while u::call(p::INFO, 13, pid as u64, 0) != 0 {
        u::call(p::YIELD, 0, 0, 0);
    }
}
pub fn exercise(cap: u64, case: u64) {
    let (length, manifest) = load(cap);
    let ticket = [0; 192];
    if case == 9 {
        u::expect(
            operation(p::VERIFY_IMAGE, length, &manifest, &ticket, 0) == 1,
            3610,
        );
        let mut bad = manifest;
        bad[191] ^= 1;
        u::expect(
            operation(p::AUTHORIZE_UPDATE, length, &bad, &ticket, 1) == -129,
            3611,
        );
        unsafe {
            (&mut *core::ptr::addr_of_mut!(LOADED))[length - 1] ^= 1;
        }
        u::expect(
            operation(p::VERIFY_IMAGE, length, &manifest, &ticket, 0) == -129,
            3612,
        );
        unsafe {
            (&mut *core::ptr::addr_of_mut!(LOADED))[length - 1] ^= 1;
        }
        u::expect(
            u::call(p::AUTHORIZE_UPDATE, u64::MAX, 40, 0) == p::POINTER,
            3613,
        );
        wait(operation(
            p::AUTHORIZE_UPDATE,
            length,
            &manifest,
            &ticket,
            1,
        ));
        let transaction = [9; 16];
        ok(cap, p::FS_BEGIN, [0; 4], &transaction);
        write(cap, PATH, V2, false);
        write(cap, MANIFEST, M2, false);
        ok(cap, p::FS_COMMIT, [0; 4], &transaction);
        let (length, manifest) = load(cap);
        u::expect(
            operation(p::VERIFY_IMAGE, length, &manifest, &ticket, 0) == 2,
            3614,
        );
        wait(operation(
            p::AUTHORIZE_UPDATE,
            length,
            &manifest,
            &ticket,
            1,
        ));
        // Replay the independently signed older executable after the counter write.
        unsafe {
            (&mut *core::ptr::addr_of_mut!(LOADED))[..V1.len()].copy_from_slice(V1);
        }
        let mut old = [0; 192];
        old.copy_from_slice(M1);
        u::expect(
            operation(p::AUTHORIZE_UPDATE, V1.len(), &old, &ticket, 1) == p::PERMISSION,
            3615,
        );
        u::expect(u::info(16) == 2, 3616);
        u::report(0x351, 2, 2);
    } else {
        u::expect(
            operation(p::AUTHORIZE_UPDATE, length, &manifest, &ticket, 1) == p::PERMISSION,
            3620,
        );
        if case == 13 {
            u::expect(u::info(16) == 0, 3630);
            u::report(0x353, case, 0);
            return;
        }
        let mut ticket = [0; 192];
        u::expect(
            u::call(p::INFO, 17, ticket.as_mut_ptr() as u64, 192) == 0,
            3621,
        );
        if case == 10 {
            let mut bad = ticket;
            bad[191] ^= 1;
            u::expect(
                operation(p::AUTHORIZE_UPDATE, length, &manifest, &bad, 2) == p::PERMISSION,
                3622,
            );
            wait(operation(
                p::AUTHORIZE_UPDATE,
                length,
                &manifest,
                &ticket,
                2,
            ));
            u::expect(u::info(16) == 1, 3623);
        }
        u::expect(
            operation(p::AUTHORIZE_UPDATE, length, &manifest, &ticket, 2) == p::PERMISSION,
            3624,
        );
        u::report(0x352, case, u::info(16));
    }
}
