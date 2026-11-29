#![no_std]
#![no_main]
use phikernel_native_r03::{fs::hash, net};
use phikernel_native_services::{self as u, p};
static mut REQUEST: u64 = 0x6000;
fn request(cap: u64, op: u64, args: [u64; 4], bytes: &[u8]) -> p::Message {
    let mut m = p::Message::EMPTY;
    unsafe {
        REQUEST += 1;
        m.id = REQUEST;
    }
    m.operation = op;
    m.argument = args;
    m.length = bytes.len() as u64;
    m.bytes[..bytes.len()].copy_from_slice(bytes);
    u::rpc(cap, &m).unwrap_or_else(|_| u::exit(2))
}
fn ok(cap: u64, op: u64, args: [u64; 4], bytes: &[u8]) -> p::Message {
    let r = request(cap, op, args, bytes);
    u::expect(r.argument[0] as i64 >= 0, 5200 + op);
    r
}
fn error(cap: u64, op: u64, args: [u64; 4], bytes: &[u8], expected: i64) {
    let r = request(cap, op, args, bytes);
    u::expect(r.argument[0] as i64 == expected, 5300 + op);
}
fn open(cap: u64, address: u32, ttl: u64) -> u64 {
    ok(
        cap,
        p::NET_OPEN,
        [address as u64, net::PEER_PORT as u64, 3, ttl],
        &[],
    )
    .argument[0]
}
fn receive(cap: u64, h: u64, data: &[u8]) {
    let m = ok(cap, p::NET_RECV, [h, 0, 0, 0], &[]);
    u::expect(
        m.length == data.len() as u64 && m.bytes[..data.len()] == *data,
        5201,
    );
}
#[no_mangle]
pub extern "C" fn _start(_role: u64) -> ! {
    let cap = u::lookup(1).unwrap_or_else(|_| u::exit(2));
    u::expect(u::lookup(0) == Err(p::PERMISSION), 5202);
    let mut nonce = [0; 64];
    let size = u::call(p::INFO, 14, nonce.as_mut_ptr() as u64, 64);
    u::expect(size == 32, 5203);
    let mut payload = [0; 48];
    payload[..16].copy_from_slice(b"PHI-NATIVE-UDP04");
    payload[16..].copy_from_slice(&nonce[..32]);
    error(
        cap,
        p::NET_OPEN,
        [0xcb007109, net::PEER_PORT as u64, 3, 1000],
        &[],
        p::PERMISSION,
    );
    error(
        cap,
        p::NET_OPEN,
        [net::PEER as u64, 53, 3, 1000],
        &[],
        p::PERMISSION,
    );
    error(
        cap,
        p::NET_OPEN,
        [net::PEER as u64, net::PEER_PORT as u64, 4, 1000],
        &[],
        p::INVALID,
    );
    error(cap, p::NET_RECV, [u64::MAX, 0, 0, 0], &[], p::STALE);
    error(
        cap,
        p::NET_FRAME_TX,
        [0; 4],
        b"no raw device authority",
        p::UNSUPPORTED,
    );
    let h = open(cap, net::LOOPBACK, 1000);
    error(cap, p::NET_ECHO, [h, 0, 0, 0], &payload, p::PERMISSION);
    error(cap, p::NET_ECHO, [u64::MAX, 0, 0, 0], &payload, p::STALE);
    ok(cap, p::NET_SEND, [h, 0, 0, 0], &payload);
    receive(cap, h, &payload);
    error(cap, p::NET_RECV, [h, 0, 0, 0], &[], p::AGAIN);
    ok(cap, p::NET_CLOSE, [h, 0, 0, 0], &[]);
    error(cap, p::NET_RECV, [h, 0, 0, 0], &[], p::STALE);
    let expired = open(cap, net::LOOPBACK, 1);
    let until = u::ticks() + 2;
    while u::ticks() < until {
        u::call(p::YIELD, 0, 0, 0);
    }
    error(cap, p::NET_RECV, [expired, 0, 0, 0], &[], p::TIMED_OUT);
    ok(cap, p::NET_CLOSE, [expired, 0, 0, 0], &[]);
    let mut handles = [0; net::SOCKETS];
    for h in &mut handles {
        *h = open(cap, net::LOOPBACK, 1000);
    }
    error(
        cap,
        p::NET_OPEN,
        [net::LOOPBACK as u64, net::PEER_PORT as u64, 3, 1000],
        &[],
        p::EXHAUSTED,
    );
    for h in &handles[..net::SOCKETS - 1] {
        ok(cap, p::NET_CLOSE, [*h, 0, 0, 0], &[]);
    }
    let orphan = handles[net::SOCKETS - 1];
    ok(cap, p::NET_SEND, [orphan, 0, 0, 0], &payload); // deliberately leave data/handle for exit cleanup
    let h = open(cap, net::PEER, 1000);
    error(cap, p::NET_SEND, [h, 0, 0, 0], &[], p::INVALID);
    if u::info(0) == 2 {
        error(cap, p::NET_SEND, [h, 0, 0, 0], &payload, p::TIMED_OUT);
        u::report(0x443, 1, 0);
    } else {
        ok(cap, p::NET_SEND, [h, 0, 0, 0], &payload);
        receive(cap, h, &payload);
        u::report(0x441, 1, payload.len() as u64);
        let mut challenge = payload;
        challenge[..16].copy_from_slice(b"PHI-NATIVE-ICMP4");
        error(cap, p::NET_ECHO, [h, 0, 0, 0], &[], p::INVALID);
        let echo = ok(cap, p::NET_ECHO, [h, 0, 0, 0], &challenge);
        u::expect(
            echo.length == challenge.len() as u64
                && echo.argument[0] == challenge.len() as u64
                && echo.bytes[..challenge.len()] == challenge,
            5204,
        );
        u::report(0x444, 1, challenge.len() as u64);
    }
    ok(cap, p::NET_CLOSE, [h, 0, 0, 0], &[]);
    let digest = hash(&payload);
    u::report(
        0x430,
        u64::from_le_bytes(digest[..8].try_into().unwrap()),
        payload.len() as u64,
    );
    u::exit(0)
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    u::report(0xfff, 2, 0);
    u::exit(2)
}
