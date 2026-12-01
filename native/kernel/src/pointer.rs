//! Bounded QEMU PS/2 auxiliary pointer reference, separate from keyboard profiles.
use crate::{arch,display,emit,fail,io};
use phikernel_native::{framebuffer::{self,Layout},input::{MousePacket,Pointer}};
fn status()->u8{unsafe{io::in8(0x64)}}
fn wait_input(deadline:u64){
    while status()&2!=0{if arch::input_clock_now()>=deadline{fail("R04_MOUSE_INPUT_TIMEOUT");}arch::input_clock_wait();}
}
fn command(value:u8,deadline:u64){wait_input(deadline);unsafe{io::out8(0x64,value);}}
fn data(value:u8,deadline:u64){wait_input(deadline);unsafe{io::out8(0x60,value);}}
fn receive(aux:bool,deadline:u64)->u8{
    loop{
        let s=status();
        if s&1!=0{
            if s&0xc0!=0 || (s&0x20!=0)!=aux{fail("R04_MOUSE_SOURCE");}
            return unsafe{io::in8(0x60)};
        }
        if arch::input_clock_now()>=deadline{fail("R04_MOUSE_READ_TIMEOUT");}
        arch::input_clock_wait();
    }
}
fn ack(value:u8,deadline:u64){
    command(0xd4,deadline);data(value,deadline);
    if receive(true,deadline)!=0xfa{fail("R04_MOUSE_ACK");}
}
fn initialize(deadline:u64)->u8{
    command(0xad,deadline);command(0xa7,deadline);
    for _ in 0..32{if status()&1==0{break;}unsafe{io::in8(0x60);}}
    if status()&1!=0{fail("R04_MOUSE_FLUSH");}
    command(0x60,deadline);data(0x70,deadline); // both clocks disabled, IRQs off
    command(0xa8,deadline); // auxiliary clock on, keyboard still disabled
    ack(0xf6,deadline);ack(0xf2,deadline);
    let id=receive(true,deadline);
    if id!=0{fail("R04_MOUSE_DEVICE_ID");}
    ack(0xf4,deadline);
    command(0x20,deadline);
    if receive(false,deadline)&0x73!=0x50{fail("R04_MOUSE_CONFIG");}
    id
}
fn pixel(l:Layout,x:u32,y:u32,color:u32){
    let at=l.base+l.offset(x,y).unwrap_or_else(||fail("R04_MOUSE_PIXEL")) as u64;
    let value=l.encode(color);
    unsafe{(at as *mut u32).write_volatile(value);}
    if unsafe{(at as *const u32).read_volatile()}&0xffffff!=value{fail("R04_MOUSE_READBACK");}
}
fn cursor(l:Layout,nonce:&[u8],old:Option<Pointer>,p:Pointer){
    if let Some(old)=old{
        for y in old.y-6..=old.y+6{for x in old.x-6..=old.x+6{
            pixel(l,x,y,framebuffer::rgb(x,y,l.width,l.height,nonce));
        }}
    }
    for y in p.y-6..=p.y+6{for x in p.x-6..=p.x+6{
        if x.abs_diff(p.x)<=1||y.abs_diff(p.y)<=1{
            pixel(l,x,y,if p.down{0xe8ad55}else{0xffffff});
        }
    }}
    // Persistent click indicator, outside the pointer region.
    for y in 16..32{for x in 144..176{
        pixel(l,x,y,if p.clicks!=0{0x36bca0}else{0x314b60});
    }}
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
}
pub fn run(l:Layout,nonce:&[u8])->!{
    display::paint(l,nonce);
    let init=arch::input_clock_start();
    let id=initialize(init+128);
    let mut p=Pointer{x:l.width/2,y:l.height/2,down:false,clicks:0};
    cursor(l,nonce,None,p);
    let start=arch::input_clock_now();
    emit("pointer_ready",format_args!(",\"base\":{},\"width\":{},\"height\":{},\"stride\":{},\"bytes\":{},\"pixel_format\":{},\"readback\":true,\"owned_cr3\":true,\"firmware_services_available\":false,\"x\":{},\"y\":{},\"down\":false,\"clicks\":0,\"tick\":{},\"device_id\":{},\"polling\":true",l.base,l.width,l.height,l.stride,l.bytes,l.pixel_format,p.x,p.y,start,id));
    for index in 0..5{
        let raw=[receive(true,start+2048),receive(true,start+2048),receive(true,start+2048)];
        let packet=MousePacket::decode(raw).unwrap_or_else(|_|fail("R04_MOUSE_PACKET"));
        let next=p.advance(packet,l.width,l.height).unwrap_or_else(||fail("R04_MOUSE_BOUNDS"));
        cursor(l,nonce,Some(p),next);p=next;
        emit("pointer_event",format_args!(",\"index\":{},\"flags\":{},\"raw_x\":{},\"raw_y\":{},\"dx\":{},\"dy\":{},\"x\":{},\"y\":{},\"down\":{},\"clicks\":{},\"tick\":{},\"readback\":true",index,raw[0],raw[1],raw[2],packet.dx,packet.dy,p.x,p.y,p.down,p.clicks,arch::input_clock_now()));
    }
    if p.down||p.clicks!=1{fail("R04_MOUSE_CLICK");}
    ack(0xf5,start+2048);command(0xa7,start+2048);command(0x20,start+2048);
    if receive(false,start+2048)&0x73!=0x70{fail("R04_MOUSE_DISABLE");}
    let elapsed=arch::input_clock_now()-start;
    if elapsed>=2048{fail("R04_MOUSE_DEADLINE");}
    arch::input_clock_stop();
    emit("pointer_complete",format_args!(",\"count\":5,\"elapsed_ticks\":{},\"controller_disabled\":true,\"clicks\":1",elapsed));
    display::ready(l)
}
