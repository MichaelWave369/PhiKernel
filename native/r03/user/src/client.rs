#![no_std]
#![no_main]
use phikernel_native_r03::{fs, net};
use phikernel_native_services::{self as u, p};
mod updates;
static mut REQUEST: u64 = 0;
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
fn ok(cap: u64, operation: u64, args: [u64; 4], bytes: &[u8]) -> p::Message {
    let r = request(cap, operation, args, bytes);
    u::expect(r.argument[0] as i64 >= 0, operation);
    r
}
fn expect_error(cap: u64, op: u64, args: [u64; 4], bytes: &[u8], error: i64) {
    let r = request(cap, op, args, bytes);
    u::expect(r.argument[0] as i64 == error, op + 1000);
}
fn open(cap: u64, path: &[u8], rights: u64, ttl: u64) -> u64 {
    ok(cap, p::FS_OPEN, [rights, ttl, 0, 0], path).argument[0]
}
fn payload() -> [u8; 304] {
    let mut data = [0; 304];
    let mut seed = [0u8; 64];
    let n = u::call(p::INFO, 14, seed.as_mut_ptr() as u64, 64);
    u::expect(n > 0, 2000);
    for i in 0..256 {
        data[i] = (i as u8) ^ seed[i % n as usize];
    }
    data[300..].copy_from_slice(b"tail");
    data
}
fn exercise_network() {
    let cap = u::lookup(9).unwrap_or_else(|_| u::exit(2));
    u::expect(u::lookup(8) == Err(p::PERMISSION), 5400);
    if u::info(28) == 1 {
        // This profile's test request blocks until verified recovery
        // or a bounded timer deadline; no CPU-speed-dependent polling.
        u::expect(u::call(p::REPORT,0x4e4,1,0) == 0 && u::info(28) == 2,5405);
    }
    let mut nonce = [0; 64];
    u::expect(u::call(p::INFO, 14, nonce.as_mut_ptr() as u64, 64) == 32, 5401);
    let mut payload = [0u8; 48];
    payload[..16].copy_from_slice(b"PHI-NATIVE-UDP04");
    payload[16..].copy_from_slice(&nonce[..32]);
    let h = ok(cap, p::NET_OPEN, [net::PEER as u64, net::PEER_PORT as u64, 3, 1000], &[]).argument[0];
    expect_error(cap, p::NET_FRAME_TX, [0;4], b"no raw authority", p::UNSUPPORTED);
    ok(cap, p::NET_SEND, [h,0,0,0], &payload);
    let recv = ok(cap, p::NET_RECV, [h,0,0,0], &[]);
    u::expect(recv.length == 48 && recv.bytes[..48] == payload, 5402);
    payload[..16].copy_from_slice(b"PHI-NATIVE-ICMP4");
    let echo = ok(cap, p::NET_ECHO, [h,0,0,0], &payload);
    u::expect(echo.length == 48 && echo.bytes[..48] == payload, 5403);
    // Leave this socket to be cleaned on process exit along with the file handle.
    u::report(0x4e3, 48, 48);
    if u::info(27) != 0 {
        for _ in 0..10000 {
            if u::info(27) == 2 { break; }
            u::call(p::YIELD, 0, 0, 0);
        }
        u::expect(u::info(27) == 2, 5404);
    }
}
#[no_mangle]
pub extern "C" fn _start(_role: u64) -> ! {
    let case = u::info(0);
    if u::info(19) == 1 {
        // The application UPDATE warrant is deliberately insufficient for
        // BOOT_INSTALL, including when restored files contain signed images.
        u::expect(
            u::call(p::BOOT_SOURCE, u64::MAX, 32, 0) == p::PERMISSION,
            2022,
        );
        u::report(0x335, 512, 1024);
        if u::info(10) != 0 {
            u::expect(u::info(22) == 0, 2023);
            u::expect(
                u::call(p::AUTHORIZE_UPDATE, u64::MAX, 0, 0) == p::PERMISSION,
                2024,
            );
            u::report(0x334, 0, 0);
        }
    }
    let cap = loop {
        match u::lookup(1) {
            Ok(c) => break c,
            Err(p::AGAIN) => {
                u::call(p::YIELD, 0, 0, 0);
            }
            _ => u::exit(2),
        }
    };
    let data = payload();
    let path = b"/notes/durable.bin";
    if case == 1 || case == 6 || case == 7 {
        let transaction = [1u8; 16];
        ok(cap, p::FS_BEGIN, [0; 4], &transaction);
        if u::info(25) == 1 { exercise_network(); }
        ok(cap, p::FS_MKDIR, [0o700, 0, 0, 0], b"/notes");
        ok(cap, p::FS_CREATE, [0o600, 0, 0, 0], b"/notes/session.bin");
        let handle = open(cap, b"/notes/session.bin", 3, 100000);
        ok(cap, p::FS_WRITE, [handle, 0, 0, 0], &data[..256]);
        ok(cap, p::FS_WRITE, [handle, 300, 0, 0], b"tail");
        ok(cap, p::FS_TRUNCATE, [handle, 304, 0, 0], &[]);
        ok(cap, p::FS_CHMOD, [0o640, 0, 0, 0], b"/notes/session.bin");
        ok(cap, p::FS_MKDIR, [0o700, 0, 0, 0], b"/notes/sub");
        ok(cap, p::FS_CREATE, [0o600, 0, 0, 0], b"/notes/sub/item");
        expect_error(cap, p::FS_REMOVE, [0; 4], b"/notes/sub", -39);
        ok(cap, p::FS_REMOVE, [0; 4], b"/notes/sub/item");
        ok(cap, p::FS_RENAME, [0; 4], b"/notes/sub\0/notes/child");
        expect_error(
            cap,
            p::FS_RENAME,
            [0; 4],
            b"/notes\0/notes/child/loop",
            p::INVALID,
        );
        ok(cap, p::FS_REMOVE, [0; 4], b"/notes/child");
        ok(
            cap,
            p::FS_RENAME,
            [0; 4],
            b"/notes/session.bin\0/notes/durable.bin",
        );
        expect_error(
            cap,
            p::FS_CREATE,
            [0o600, 0, 0, 0],
            b"/notes/../escape",
            p::INVALID,
        );
        expect_error(
            cap,
            p::FS_WRITE,
            [handle, fs::FILE_BYTES as u64 - 1, 0, 0],
            &[0; 512],
            p::EXHAUSTED,
        );
        expect_error(cap, p::FS_READ, [u64::MAX, 0, 1, 0], &[], p::STALE);
        let bytes = ok(cap, p::FS_READ, [handle, 0, 304, 0], &[]);
        u::expect(bytes.length == 304 && bytes.bytes[..304] == data, 2001);
        ok(cap, p::FS_CHMOD, [0, 0, 0, 0], path);
        expect_error(cap, p::FS_READ, [handle, 0, 1, 0], &[], p::PERMISSION);
        ok(cap, p::FS_CHMOD, [0o640, 0, 0, 0], path);
        ok(cap, p::FS_CREATE, [0o600, 0, 0, 0], b"/notes/old-handle");
        let other = open(cap, b"/notes/old-handle", 3, 100000);
        ok(cap, p::FS_WRITE, [other, 0, 0, 0], &handle.to_le_bytes());
        ok(cap, p::FS_CLOSE, [other, 0, 0, 0], &[]);
        let expired = open(cap, path, 1, 1);
        let until = u::ticks() + 2;
        while u::ticks() < until {
            u::call(p::YIELD, 0, 0, 0);
        }
        expect_error(cap, p::FS_READ, [expired, 0, 1, 0], &[], -110);
        ok(cap, p::FS_CLOSE, [expired, 0, 0, 0], &[]);
        updates::install_initial(cap);
        let commit = ok(cap, p::FS_COMMIT, [0; 4], &transaction);
        u::expect(commit.argument[0] == 2, 2002);
        let duplicate = ok(cap, p::FS_BEGIN, [0; 4], &transaction);
        u::expect(duplicate.argument[0] == 1, 2003);
        u::expect(
            ok(cap, p::FS_COMMIT, [0; 4], &transaction).argument[0] == 2,
            2004,
        );
        ok(cap, p::FS_CLOSE, [handle, 0, 0, 0], &[]);
        expect_error(cap, p::FS_READ, [handle, 0, 1, 0], &[], p::STALE);
    } else {
        let handle = open(cap, path, 1, 100000);
        let bytes = ok(cap, p::FS_READ, [handle, 0, 304, 0], &[]);
        u::expect(bytes.length == 304 && bytes.bytes[..304] == data, 2010);
        let old = open(cap, b"/notes/old-handle", 1, 100000);
        let record = ok(cap, p::FS_READ, [old, 0, 8, 0], &[]);
        let stale = u64::from_le_bytes(record.bytes[..8].try_into().unwrap());
        expect_error(cap, p::FS_READ, [stale, 0, 1, 0], &[], p::STALE);
        ok(cap, p::FS_CLOSE, [old, 0, 0, 0], &[]);
        if case == 3 {
            let transaction = [3u8; 16];
            ok(cap, p::FS_BEGIN, [0; 4], &transaction);
            ok(cap, p::FS_CREATE, [0o600, 0, 0, 0], b"/notes/uncommitted");
            let next = open(cap, b"/notes/uncommitted", 3, 100000);
            ok(
                cap,
                p::FS_WRITE,
                [next, 0, 0, 0],
                b"must not become committed",
            );
            ok(cap, p::FS_COMMIT, [0; 4], &transaction);
            u::exit(2);
        }
        if u::info(10) != 0 {
            expect_error(cap, p::FS_BEGIN, [0; 4], &[9; 16], p::READ_ONLY);
            expect_error(cap, p::FS_OPEN, [3, 100000, 0, 0], path, p::READ_ONLY);
        } else {
            let transaction = [2u8; 16];
            ok(cap, p::FS_BEGIN, [0; 4], &transaction);
            ok(cap, p::FS_CREATE, [0o600, 0, 0, 0], b"/notes/aborted");
            ok(cap, p::FS_ABORT, [0; 4], &[]);
            expect_error(
                cap,
                p::FS_OPEN,
                [1, 100000, 0, 0],
                b"/notes/aborted",
                p::NOT_FOUND,
            );
        }
        if case == 4 {
            expect_error(
                cap,
                p::FS_OPEN,
                [1, 100000, 0, 0],
                b"/notes/uncommitted",
                p::NOT_FOUND,
            );
        }
        ok(cap, p::FS_CLOSE, [handle, 0, 0, 0], &[]);
    }
    let stat = ok(cap, p::FS_STAT, [0; 4], path);
    u::expect(
        u32::from_le_bytes(stat.bytes[..4].try_into().unwrap()) == 1001
            && u64::from_le_bytes(stat.bytes[8..16].try_into().unwrap()) == 304,
        2020,
    );
    let list = ok(cap, p::FS_LIST, [1, 0, 0, 0], b"/notes");
    u::expect(list.length != 0, 2021);
    if case >= 9 {
        updates::exercise(cap, case);
    }
    // Leave a live process-bound descriptor: termination must reclaim it.
    let _orphan = open(cap, path, 1, 100000);
    let digest = fs::hash(&data);
    u::report(
        0x330,
        u64::from_le_bytes(digest[..8].try_into().unwrap()),
        u64::from_le_bytes(stat.bytes[24..32].try_into().unwrap()),
    );
    u::exit(0)
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    u::report(0xfff, 0, 0);
    u::exit(2)
}
