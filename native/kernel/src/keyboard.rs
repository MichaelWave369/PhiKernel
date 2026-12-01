//! QEMU reference i8042, translated set 1; separate polling and IRQ profiles.
use crate::{arch,display,emit,fail,io};
use phikernel_native::{framebuffer::Layout,input::{Decoder,glyph_pixel}};
fn status()->u8 {unsafe{io::in8(0x64)}}
fn input_wait(deadline:u64) {
    while status()&2!=0 {
        if arch::input_clock_now()>=deadline {fail("R04_KBD_CONTROLLER_TIMEOUT");}
        arch::input_clock_wait();
    }
}
fn command(value:u8,deadline:u64) {input_wait(deadline);unsafe{io::out8(0x64,value);}}
fn data(value:u8,deadline:u64) {input_wait(deadline);unsafe{io::out8(0x60,value);}}
fn receive(deadline:u64)->u8 {
    loop {
        let s=status();
        if s&1!=0 {
            if s&0xe0!=0 {fail("R04_KBD_STATUS");}
            return unsafe{io::in8(0x60)};
        }
        if arch::input_clock_now()>=deadline {fail("R04_KBD_READ_TIMEOUT");}
        arch::input_clock_wait();
    }
}
fn ack(value:u8,deadline:u64) {data(value,deadline);if receive(deadline)!=0xfa {fail("R04_KBD_ACK");}}
fn initialize(deadline:u64) {
    command(0xad,deadline);command(0xa7,deadline);
    for _ in 0..32 {if status()&1==0 {break;} unsafe{io::in8(0x60);}}
    if status()&1!=0 {fail("R04_KBD_FLUSH");}
    command(0x60,deadline);data(0x60,deadline); // translation, disabled auxiliary clock, IRQs off
    command(0xae,deadline);
    ack(0xf5,deadline);ack(0xf0,deadline);ack(2,deadline);ack(0xf4,deadline);
    command(0x20,deadline);
    if receive(deadline)&0x73!=0x60 {fail("R04_KBD_CONFIG");}
}
pub(crate) fn paint_digit(l:Layout,index:u32,digit:u8) {
    let x0=160+index*32;
    for y in 0..40 {for x in 0..24 {
        let color=if glyph_pixel(digit,x/8,y/8){0xe8ad55}else{0x10202d};
        let at=l.base+l.offset(x0+x,192+y).unwrap_or_else(||fail("R04_KBD_PIXEL")) as u64;
        unsafe{(at as *mut u32).write_volatile(l.encode(color));}
    }}
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    for y in 0..40 {for x in 0..24 {
        let color=if glyph_pixel(digit,x/8,y/8){0xe8ad55}else{0x10202d};
        let at=l.base+l.offset(x0+x,192+y).unwrap() as u64;
        if unsafe{(at as *const u32).read_volatile()}&0xffffff!=l.encode(color){fail("R04_KBD_READBACK");}
    }}
}
pub fn run(l:Layout,nonce:&[u8])->! {
    display::paint(l,nonce);
    let init=arch::input_clock_start();
    initialize(init+128);
    let irq=crate::MODE=="r04-keyboard-irq";
    if irq {
        arch::keyboard_irq_start();
        command(0x60,init+128); data(0x61,init+128);
    }
    let start=arch::input_clock_now();
    emit("keyboard_ready",format_args!(",\"base\":{},\"width\":{},\"height\":{},\"stride\":{},\"bytes\":{},\"pixel_format\":{},\"readback\":true,\"owned_cr3\":true,\"firmware_services_available\":false,\"translated_set\":1,\"polling\":{},\"tick\":{}",l.base,l.width,l.height,l.stride,l.bytes,l.pixel_format,!irq,start));
    let mut decoder=Decoder::new();
    let mut index=0u32;
    while index<6 {
        let scan=if irq {arch::keyboard_irq_receive(start+2048)} else {receive(start+2048)};
        if let Some((make,release,digit))=decoder.push(scan).unwrap_or_else(|_|fail("R04_KBD_SEQUENCE")) {
            paint_digit(l,index,digit);
            emit("keyboard_event",format_args!(",\"index\":{},\"make\":{},\"break\":{},\"digit\":{},\"tick\":{}",index,make,release,digit,arch::input_clock_now()));
            index+=1;
        }
    }
    // No further keyboard authority in the completed test.
    if irq {
        arch::keyboard_irq_mask();
        command(0x60,start+2048);data(0x60,start+2048);
    }
    ack(0xf5,start+2048);
    command(0xad,start+2048); command(0x20,start+2048);
    if receive(start+2048)&0x73!=0x70 {fail("R04_KBD_DISABLE");}
    let elapsed=arch::input_clock_now()-start;
    if elapsed>=2048 {fail("R04_KBD_DEADLINE");}
    if irq {arch::keyboard_irq_retired();}
    arch::input_clock_stop();
    emit("keyboard_complete",format_args!(",\"count\":6,\"elapsed_ticks\":{},\"controller_disabled\":true",elapsed));
    display::ready(l)
}

// In the ring-3 profile the R0.2 trap stack owns interrupts. Controller
// setup/teardown are bounded synchronous transactions with IF clear.
fn client_wait(mask:u8,want:u8)->u8 {
    for _ in 0..100000 {let s=status();if s&mask==want{return s;}core::hint::spin_loop();}
    fail("R04_INPUT_CONTROLLER_TIMEOUT")
}
fn client_command(value:u8){client_wait(2,0);unsafe{io::out8(0x64,value);}}
fn client_data(value:u8){client_wait(2,0);unsafe{io::out8(0x60,value);}}
fn client_receive()->u8 {
    if client_wait(1,1)&0xe0!=0{fail("R04_INPUT_CONTROLLER_STATUS");}
    unsafe{io::in8(0x60)}
}
fn client_ack(value:u8){client_data(value);if client_receive()!=0xfa{fail("R04_INPUT_CONTROLLER_ACK");}}
pub fn client_start(){
    if crate::MODE!="r04-input-client"{fail("R04_INPUT_MODE");}
    client_command(0xad);client_command(0xa7);
    for _ in 0..32 {if status()&1==0{break;}unsafe{io::in8(0x60);}}
    if status()&1!=0{fail("R04_INPUT_FLUSH");}
    client_command(0x60);client_data(0x60);client_command(0xae);
    client_ack(0xf5);client_ack(0xf0);client_ack(2);client_ack(0xf4);
    client_command(0x20);
    if client_receive()&0x73!=0x60{fail("R04_INPUT_CONFIG");}
    arch::keyboard_client_apic();arch::keyboard_irq_start();
    client_command(0x60);client_data(0x61);
}
pub fn client_stop(){
    arch::keyboard_irq_mask();
    client_command(0x60);client_data(0x60);
    client_ack(0xf5);client_command(0xad);client_command(0x20);
    if client_receive()&0x73!=0x70{fail("R04_INPUT_DISABLE");}
    arch::keyboard_irq_retired();
}
