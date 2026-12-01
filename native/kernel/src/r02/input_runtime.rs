//! Fixed two-process input client experiment, not a general input server.
use super::{arch::{self,Frame,Fx},memory::{self,Memory,Space}};
use crate::{emit,fail,keyboard};
use core::mem::MaybeUninit;
use phikernel_native::{framebuffer::{self,Layout},input::Decoder,memory::MemoryMap,mechanisms::{CapTable,RECEIVE,SEND}};
const PROGRAM:&[u8]=include_bytes!(env!("PHI_USER_PROGRAM"));
const READ:u64=0x370;
const DRAW:u64=0x371;
const REVOKE:u64=0x372;
const EXIT:u64=0x373;
const INPUT:u16=0x370;
const SURFACE:u16=0x371;
static mut CAPTURE:Option<(Layout,[u8;32])>=None;
static mut RUNTIME:MaybeUninit<Runtime>=MaybeUninit::uninit();
struct Runtime {
    memory:Memory, spaces:[Space;2],frames:[Frame;2],fx:[Fx;2],idle:Frame,idle_fx:Fx,
    layout:Layout,caps:CapTable<2>,active:usize,baseline:usize,ticks:u64,start:u64,
    stage:u8,index:u32,wait:Option<u64>,event:Option<(u8,u8,u8)>,decoder:Decoder,
}
pub fn capture(l:Layout,n:&[u8]){
    if !l.valid()||!framebuffer::valid_nonce(n){fail("R04_INPUT_LAYOUT");}
    let mut nonce=[0;32];nonce.copy_from_slice(n);
    unsafe{core::ptr::addr_of_mut!(CAPTURE).write(Some((l,nonce)));}
}
pub fn start(map:MemoryMap<'static>)->!{
    let (layout,nonce)=unsafe{(*core::ptr::addr_of!(CAPTURE)).unwrap()};
    let ptr=core::ptr::addr_of_mut!(RUNTIME).cast::<Runtime>();
    let r=unsafe{ptr.write(Runtime{memory:Memory::new(map),spaces:[Space::EMPTY;2],frames:[Frame::EMPTY;2],fx:[Fx::ZERO;2],
        idle:arch::idle_frame(),idle_fx:arch::default_fx(),layout,caps:CapTable::new(),active:0,baseline:0,ticks:0,start:0,stage:0,index:0,wait:None,event:None,decoder:Decoder::new()});&mut *ptr};
    let guards=arch::guards();
    r.memory.initialize(&guards);r.memory.display_aperture(layout);
    arch::activate(r.memory.root);arch::evidence();
    for guard in guards{arch::guard_probe(guard);}
    crate::display::paint(layout,&nonce);
    r.baseline=r.memory.allocated();
    let input=r.caps.issue(211,INPUT,RECEIVE,u64::MAX).unwrap();
    let draw=r.caps.issue(211,SURFACE,SEND,u64::MAX).unwrap();
    for i in 0..2{
        let pid=210+i as u64;
        r.spaces[i]=r.memory.create_space(pid,PROGRAM,false).unwrap();
        let s=&r.spaces[i];
        if s.root==r.memory.root||r.memory.user_pointer(s,layout.base,4,true).is_ok(){fail("R04_INPUT_ISOLATION");}
        let mut data=[0u8;64];
        for (j,n) in [pid,input,draw,layout.base].iter().enumerate(){data[j*8..j*8+8].copy_from_slice(&n.to_le_bytes());}
        r.memory.copy_to(s,memory::DATA,&data).unwrap();
        r.frames[i]=Frame{rip:memory::CODE,cs:arch::USER_CS,ss:arch::USER_SS,rsp:memory::STACK_TOP,flags:0x202,..Frame::EMPTY};
        r.fx[i]=arch::default_fx();
        emit("input_admit",format_args!(",\"pid\":{},\"root\":{},\"pages\":{},\"input_granted\":{},\"draw_granted\":{},\"raw_io\":false",pid,s.root,r.memory.owner_pages(pid),i==1,i==1));
    }
    if r.spaces[0].root==r.spaces[1].root{fail("R04_INPUT_ROOT");}
    arch::start_timer();
    // Arm the controller only after the negative process has been retired.
    unsafe{arch::phi2_launch(r.resume())}
}
pub fn trap(f:&mut Frame,root:u64)->*const arch::Return{
    unsafe{(&mut *core::ptr::addr_of_mut!(RUNTIME).cast::<Runtime>()).trap(f,root)}
}
impl Runtime{
    fn resume(&self)->*const arch::Return{
        if self.wait.is_some(){arch::return_to(&self.idle,self.memory.root,&self.idle_fx)}
        else{arch::return_to(&self.frames[self.active],self.spaces[self.active].root,&self.fx[self.active])}
    }
    fn retire(&mut self,i:usize,fault:bool){
        let pid=self.spaces[i].owner;let root=self.spaces[i].root;let pages=self.memory.owner_pages(pid);
        self.memory.destroy_space(&mut self.spaces[i]);self.caps.cleanup(pid);
        if self.memory.owner_pages(pid)!=0{fail("R04_INPUT_RECLAIM");}
        emit("input_finish",format_args!(",\"pid\":{},\"root\":{},\"faulted\":{},\"pages_reclaimed\":{},\"owner_pages\":0",pid,root,fault,pages));
    }
    fn call(&self,op:u64,result:i64){
        emit("input_call",format_args!(",\"pid\":{},\"root\":{},\"op\":{},\"result\":{}",self.spaces[self.active].owner,self.spaces[self.active].root,op,result));
    }
    fn trap(&mut self,f:&mut Frame,root:u64)->*const arch::Return{
        let i=self.active;let pid=self.spaces[i].owner;
        if self.wait.is_some(){
            if f.cs!=arch::KERNEL_CS||root!=self.memory.root||!matches!(f.vector,32|49){fail("R04_INPUT_IDLE");}
        }else{
            if f.cs!=arch::USER_CS||f.ss!=arch::USER_SS||root!=self.spaces[i].root||!arch::trap_stack(f,f.vector)
                || f.rip<memory::CODE||f.rip>=memory::CODE+PROGRAM.len() as u64||f.rsp<memory::STACK_LOW||f.rsp>memory::STACK_TOP{fail("R04_INPUT_CONTEXT");}
            self.frames[i]=*f;self.frames[i].flags=(f.flags&0xcd5)|0x202;self.fx[i]=arch::saved_fx();
        }
        if f.vector==32{
            arch::timer_eoi();self.ticks+=1;
            if self.ticks>=2048{fail("R04_INPUT_WATCHDOG");}
            return self.resume();
        }
        if f.vector==49{
            if i!=1||self.wait.is_none(){fail("R04_INPUT_UNEXPECTED_IRQ");}
            crate::arch::keyboard_irq_capture();
            let scan=crate::arch::keyboard_irq_pop().unwrap_or_else(||fail("R04_INPUT_QUEUE"));
            if let Some(pair)=self.decoder.push(scan).unwrap_or_else(|_|fail("R04_INPUT_PAIR")){
                let address=self.wait.take().unwrap();
                self.memory.copy_to(&self.spaces[i],address,&[pair.2]).unwrap();
                self.event=Some(pair);self.frames[i].set_ax(0);
                emit("input_deliver",format_args!(",\"pid\":211,\"root\":{},\"index\":{},\"digit\":{},\"tick\":{},\"bytes\":1",self.spaces[i].root,self.index,pair.2,self.ticks));
            }
            return self.resume();
        }
        if f.vector==13 && i==0 && self.stage==1 && f.error==0 {
            // The fault must be the actual one-byte IN AL,DX instruction.
            let mut instruction=[0u8;1];self.memory.copy_from(&self.spaces[0],f.rip,&mut instruction).unwrap();
            if instruction!=[0xec]||f.arg2()!=0x60{fail("R04_INPUT_PORT_INSTRUCTION");}
            emit("input_fault",format_args!(",\"pid\":210,\"root\":{},\"vector\":13,\"error\":0,\"port\":96,\"cs\":27",root));
            self.retire(0,true);self.active=1;self.stage=2;
            keyboard::client_start();
            return self.resume();
        }
        if f.vector!=128{fail("R04_INPUT_TRAP");}
        let op=f.ax();let token=f.arg0();
        let result:i64=match op{
            READ=>{
                if self.caps.check(pid,token,RECEIVE,self.ticks)!=Ok(INPUT){-13}
                else if f.arg2()!=1||self.memory.user_pointer(&self.spaces[i],f.arg1(),1,true).is_err(){-14}
                else{
                    if i!=1||self.stage!=3||self.index>=6||self.event.is_some(){fail("R04_INPUT_WAIT_STATE");}
                    self.wait=Some(f.arg1());
                    emit("input_wait",format_args!(",\"pid\":211,\"root\":{},\"index\":{},\"tick\":{}",root,self.index,self.ticks));
                    if self.index==0{
                        self.start=self.ticks;
                        let l=self.layout;
                        emit("keyboard_ready",format_args!(",\"base\":{},\"width\":{},\"height\":{},\"stride\":{},\"bytes\":{},\"pixel_format\":{},\"readback\":true,\"owned_cr3\":true,\"firmware_services_available\":false,\"translated_set\":1,\"polling\":false,\"tick\":{}",l.base,l.width,l.height,l.stride,l.bytes,l.pixel_format,self.start));
                    }
                    return self.resume();
                }
            }
            DRAW=>{
                if self.caps.check(pid,token,SEND,self.ticks)!=Ok(SURFACE){-13}
                else{
                    let (make,release,digit)=self.event.take().unwrap_or_else(||fail("R04_INPUT_DRAW_EVENT"));
                    if self.stage!=3||i!=1||f.arg1()!=self.index as u64||f.arg2()!=digit as u64{fail("R04_INPUT_DRAW_VALUE");}
                    keyboard::paint_digit(self.layout,self.index,digit);
                    self.call(op,0);
                    emit("keyboard_event",format_args!(",\"index\":{},\"make\":{},\"break\":{},\"digit\":{},\"tick\":{}",self.index,make,release,digit,self.ticks));
                    self.index+=1;
                    if self.index==6{keyboard::client_stop();self.stage=4;}
                    self.frames[i].set_ax(0);return self.resume();
                }
            }
            REVOKE=>{
                if i!=1||self.stage!=4||self.caps.check(pid,token,RECEIVE,self.ticks)!=Ok(INPUT)
                    ||self.caps.check(pid,f.arg1(),SEND,self.ticks)!=Ok(SURFACE){fail("R04_INPUT_REVOKE");}
                self.caps.revoke(pid,token).unwrap();self.caps.revoke(pid,f.arg1()).unwrap();0
            }
            EXIT=>{
                if i!=1||self.stage!=7||self.index!=6||self.caps.live()!=0||self.event.is_some()||self.wait.is_some(){fail("R04_INPUT_EXIT");}
                self.call(op,0);self.retire(i,false);
                if self.memory.allocated()!=self.baseline{fail("R04_INPUT_BASELINE");}
                arch::stop_timer();
                emit("input_complete",format_args!(",\"baseline_frames\":{},\"final_frames\":{},\"live_caps\":0,\"delivered\":6,\"draws\":6",self.baseline,self.memory.allocated()));
                emit("keyboard_complete",format_args!(",\"count\":6,\"elapsed_ticks\":{},\"controller_disabled\":true",self.ticks-self.start));
                crate::display::ready(self.layout)
            }
            _=>fail("R04_INPUT_ABI")
        };
        let expected=match self.stage{0=>(0,READ,-13),2=>(1,READ,-14),4=>(1,REVOKE,0),5=>(1,READ,-13),6=>(1,DRAW,-13),_=>fail("R04_INPUT_STAGE")};
        if (i,op,result)!=expected{fail("R04_INPUT_RESULT");}
        self.stage+=1;self.call(op,result);self.frames[i].set_ax(result as u64);self.resume()
    }
}
