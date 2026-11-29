#![no_std]
use core::arch::asm;
pub use phikernel_native_r03::protocol as p;
pub fn call(number: u64, a: u64, b: u64, c: u64) -> i64 {
    let result: i64;
    unsafe {
        asm!("int 0x80",inlateout("rax")number=>result,in("rdi")a,in("rsi")b,in("rdx")c,options(nostack));
    }
    result
}
pub fn report(code: u64, a: u64, b: u64) {
    call(p::REPORT, code, a, b);
}
pub fn exit(code: u64) -> ! {
    call(p::EXIT, code, 0, 0);
    loop {
        unsafe {
            asm!("ud2", options(noreturn));
        }
    }
}
pub fn lookup(name: u64) -> Result<u64, i64> {
    let r = call(p::LOOKUP, name, 1, 0);
    if r < 0 {
        Err(r)
    } else {
        Ok(r as u64)
    }
}
static mut DEFERRED: [p::Envelope; 4] = [p::Envelope::EMPTY; 4];
static mut DEFERRED_COUNT: usize = 0;
fn receive_raw() -> p::Envelope {
    let mut envelope = p::Envelope::EMPTY;
    let r = call(
        p::RECEIVE,
        &mut envelope as *mut _ as u64,
        core::mem::size_of::<p::Envelope>() as u64,
        0,
    );
    if r < 0 {
        report(0xf01, r as u64, 0);
        exit(2);
    }
    envelope
}
pub fn receive() -> p::Envelope {
    unsafe {
        if DEFERRED_COUNT != 0 {
            let first = DEFERRED[0];
            for i in 1..DEFERRED_COUNT {
                DEFERRED[i - 1] = DEFERRED[i];
            }
            DEFERRED_COUNT -= 1;
            return first;
        }
    }
    receive_raw()
}
pub fn send(cap: u64, message: &p::Message) -> Result<(), i64> {
    let r = call(
        p::SEND,
        cap,
        message as *const _ as u64,
        core::mem::size_of::<p::Message>() as u64,
    );
    if r < 0 {
        Err(r)
    } else {
        Ok(())
    }
}
pub fn rpc(cap: u64, message: &p::Message) -> Result<p::Message, i64> {
    send(cap, message)?;
    loop {
        let e = receive_raw();
        if e.message.id == message.id && e.message.operation == message.operation | (1 << 63) {
            return Ok(e.message);
        }
        unsafe {
            if DEFERRED_COUNT == 4 {
                return Err(p::EXHAUSTED);
            }
            DEFERRED[DEFERRED_COUNT] = e;
            DEFERRED_COUNT += 1;
        }
    }
}
pub fn reply(envelope: &p::Envelope, result: i64, bytes: &[u8]) {
    let mut m = p::Message::EMPTY;
    m.id = envelope.message.id;
    m.operation = envelope.message.operation | (1 << 63);
    m.argument[0] = result as u64;
    if bytes.len() > p::PAYLOAD {
        exit(2);
    }
    m.length = bytes.len() as u64;
    m.bytes[..bytes.len()].copy_from_slice(bytes);
    if send(envelope.reply, &m).is_err() {
        report(0xf02, envelope.sender, m.id);
    }
}
pub fn ticks() -> u64 {
    call(p::READ_TICKS, 0, 0, 0) as u64
}
pub fn info(index: u64) -> u64 {
    call(p::INFO, index, 0, 0) as u64
}
pub fn expect(condition: bool, code: u64) {
    if !condition {
        report(0xfee, code, 0);
        exit(1);
    }
}
#[no_mangle]
pub unsafe extern "C" fn memset(destination: *mut u8, value: i32, length: usize) -> *mut u8 {
    unsafe {
        asm!("cld","rep stosb",inout("rdi")destination=>_,inout("rcx")length=>_,in("al")value as u8,options(nostack));
    }
    destination
}
#[no_mangle]
pub unsafe extern "C" fn memcpy(destination: *mut u8, source: *const u8, length: usize) -> *mut u8 {
    unsafe {
        asm!("cld","rep movsb",inout("rdi")destination=>_,inout("rsi")source=>_,inout("rcx")length=>_,options(nostack));
    }
    destination
}
#[no_mangle]
pub unsafe extern "C" fn memmove(
    destination: *mut u8,
    source: *const u8,
    length: usize,
) -> *mut u8 {
    unsafe {
        if destination as usize <= source as usize {
            memcpy(destination, source, length);
        } else {
            for i in (0..length).rev() {
                destination
                    .add(i)
                    .write_volatile(source.add(i).read_volatile());
            }
        }
    }
    destination
}
#[no_mangle]
pub unsafe extern "C" fn memcmp(a: *const u8, b: *const u8, length: usize) -> i32 {
    unsafe {
        for i in 0..length {
            let x = a.add(i).read_volatile();
            let y = b.add(i).read_volatile();
            if x != y {
                return x as i32 - y as i32;
            }
        }
    }
    0
}
