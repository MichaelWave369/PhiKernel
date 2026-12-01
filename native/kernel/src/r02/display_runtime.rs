//! Fixed two-process graphics reference, not a general display server.
use super::{arch::{self,Frame,Fx},memory::{self,Memory,Space}};
use crate::{emit,fail};
use core::mem::MaybeUninit;
use phikernel_native::{framebuffer::{self,Layout},memory::MemoryMap,mechanisms::{CapTable,SEND}};
const PROGRAM:&[u8]=include_bytes!(env!("PHI_USER_PROGRAM"));
const DRAW:u64=0x360;
const REVOKE:u64=0x361;
const EXIT:u64=0x362;
const RESOURCE:u16=0x369;
static mut CAPTURE:Option<(Layout,[u8;32])>=None;
static mut RUNTIME:MaybeUninit<Runtime>=MaybeUninit::uninit();
struct Runtime {
    memory:Memory, spaces:[Space;2], frames:[Frame;2], fx:[Fx;2],
    layout:Layout, caps:CapTable<1>, active:usize, baseline:usize,
    ticks:u64, stage:usize, draws:u64,
}
pub fn capture(layout:Layout,nonce:&[u8]) {
    if !layout.valid() || !framebuffer::valid_nonce(nonce) { fail("R04_DISPLAY_CAPTURE"); }
    let mut n=[0;32]; n.copy_from_slice(nonce);
    unsafe {core::ptr::addr_of_mut!(CAPTURE).write(Some((layout,n)));}
}
pub fn start(map:MemoryMap<'static>)->! {
    let (layout,nonce)=unsafe{(*core::ptr::addr_of!(CAPTURE)).unwrap_or_else(||fail("R04_DISPLAY_CAPTURE"))};
    let ptr=core::ptr::addr_of_mut!(RUNTIME).cast::<Runtime>();
    let r=unsafe {
        ptr.write(Runtime{memory:Memory::new(map),spaces:[Space::EMPTY;2],frames:[Frame::EMPTY;2],fx:[Fx::ZERO;2],
            layout,caps:CapTable::new(),active:0,baseline:0,ticks:0,stage:0,draws:0});
        &mut *ptr
    };
    let guards=arch::guards();
    r.memory.initialize(&guards);
    r.memory.display_aperture(layout);
    arch::activate(r.memory.root);
    arch::evidence();
    for guard in guards {arch::guard_probe(guard);}
    crate::display::paint(layout,&nonce);
    r.baseline=r.memory.allocated();
    let token=r.caps.issue(201,RESOURCE,SEND,u64::MAX).unwrap_or_else(|_|fail("R04_DISPLAY_CAP"));
    for i in 0..2 {
        let pid=200+i as u64;
        r.spaces[i]=r.memory.create_space(pid,PROGRAM,false).unwrap_or_else(|_|fail("R04_DISPLAY_PROCESS"));
        let s=&r.spaces[i];
        if s.root==r.memory.root || r.memory.user_pointer(s,layout.base,4,true).is_ok() {fail("R04_DISPLAY_ISOLATION");}
        let mut data=[0u8;64];
        for (j,n) in [pid,token,layout.base].iter().enumerate(){data[j*8..j*8+8].copy_from_slice(&n.to_le_bytes());}
        for (j,n) in [160u32,192,96,36,0xe8ad55].iter().enumerate(){data[24+j*4..28+j*4].copy_from_slice(&n.to_le_bytes());}
        r.memory.copy_to(s,memory::DATA,&data).unwrap();
        r.frames[i]=Frame{rip:memory::CODE,cs:arch::USER_CS,ss:arch::USER_SS,rsp:memory::STACK_TOP,flags:0x202,..Frame::EMPTY};
        r.fx[i]=arch::default_fx();
        emit("display_admit",format_args!(",\"pid\":{},\"root\":{},\"pages\":{},\"draw_granted\":{},\"raw_framebuffer_granted\":false",pid,s.root,r.memory.owner_pages(pid),i==1));
    }
    if r.spaces[0].root==r.spaces[1].root {fail("R04_DISPLAY_ROOTS");}
    arch::start_timer();
    unsafe{arch::phi2_launch(r.resume())}
}
pub fn trap(f:&mut Frame,root:u64,address:u64)->*const arch::Return {
    let r=unsafe{&mut *core::ptr::addr_of_mut!(RUNTIME).cast::<Runtime>()};
    r.trap(f,root,address)
}
fn rectangle(bytes:&[u8;20],l:Layout)->Option<[u32;5]> {
    let mut a=[0;5]; for i in 0..5 {a[i]=u32::from_le_bytes(bytes[i*4..i*4+4].try_into().unwrap());}
    let [x,y,w,h,color]=a;
    if !l.valid() || x<144 || y<176 || w==0 || h==0 || w.checked_mul(h)?>4096 || color>0xffffff
        || x.checked_add(w)?>l.width-16 || y.checked_add(h)?>l.height-52 {return None;}
    Some(a)
}
impl Runtime {
    fn resume(&self)->*const arch::Return {
        let i=self.active;
        arch::return_to(&self.frames[i],self.spaces[i].root,&self.fx[i])
    }
    fn retire(&mut self,i:usize,fault:bool) {
        let pid=self.spaces[i].owner;
        let root=self.spaces[i].root;
        let pages=self.memory.owner_pages(pid);
        self.memory.destroy_space(&mut self.spaces[i]);
        self.caps.cleanup(pid);
        if self.memory.owner_pages(pid)!=0 {fail("R04_DISPLAY_RECLAIM");}
        emit("display_finish",format_args!(",\"pid\":{},\"root\":{},\"faulted\":{},\"pages_reclaimed\":{},\"owner_pages\":0",pid,root,fault,pages));
    }
    fn trap(&mut self,f:&mut Frame,root:u64,address:u64)->*const arch::Return {
        let i=self.active; let pid=self.spaces[i].owner;
        if f.cs!=arch::USER_CS || f.ss!=arch::USER_SS || root!=self.spaces[i].root
            || !arch::trap_stack(f,f.vector) || f.rip<memory::CODE || f.rip>=memory::CODE+PROGRAM.len() as u64
            || f.rsp<memory::STACK_LOW || f.rsp>memory::STACK_TOP {fail("R04_DISPLAY_TRAP_IDENTITY");}
        self.frames[i]=*f; self.frames[i].flags=(f.flags&0xcd5)|0x202; self.fx[i]=arch::saved_fx();
        if f.vector==32 {
            arch::timer_eoi(); self.ticks+=1;
            if self.ticks>128 {fail("R04_DISPLAY_WATCHDOG");}
            return self.resume();
        }
        if f.vector==14 && i==0 && self.stage==1 && address==self.layout.base && f.error==7 {
            emit("display_fault",format_args!(",\"pid\":{},\"root\":{},\"vector\":14,\"error\":7,\"address\":{},\"cs\":27",pid,root,address));
            if unsafe{(self.layout.base as *const u32).read_volatile()}&0xffffff != self.layout.encode(0x36bca0){fail("R04_DISPLAY_FAULT_WRITE");}
            self.retire(i,true); self.active=1; self.stage=2;
            return self.resume();
        }
        if f.vector!=128 {fail("R04_DISPLAY_UNEXPECTED_TRAP");}
        let op=f.ax(); let token=f.arg0();
        let result:i64=match op {
            DRAW=>{
                if self.caps.check(pid,token,SEND,self.ticks)!=Ok(RESOURCE) {-13}
                else if f.arg2()!=20 {-22}
                else {
                    let mut bytes=[0u8;20];
                    if self.memory.copy_from(&self.spaces[i],f.arg1(),&mut bytes).is_err(){-14}
                    else if let Some([x,y,w,h,rgb])=rectangle(&bytes,self.layout) {
                        if self.draws!=0 {fail("R04_DISPLAY_DRAW_BUDGET");}
                        let color=self.layout.encode(rgb);
                        for row in y..y+h {for col in x..x+w {
                            let at=self.layout.base+self.layout.offset(col,row).unwrap() as u64;
                            unsafe{(at as *mut u32).write_volatile(color);}
                        }}
                        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
                        for row in y..y+h {for col in x..x+w {
                            let at=self.layout.base+self.layout.offset(col,row).unwrap() as u64;
                            if unsafe{(at as *const u32).read_volatile()}&0xffffff!=color {fail("R04_DISPLAY_RECT_READBACK");}
                        }}
                        self.draws+=1;
                        emit("display_rect",format_args!(",\"pid\":{},\"x\":{},\"y\":{},\"width\":{},\"height\":{},\"color\":{},\"readback\":true",pid,x,y,w,h,rgb));
                        0
                    }else{-22}
                }
            }
            REVOKE=>if self.caps.check(pid,token,SEND,self.ticks)==Ok(RESOURCE) && self.caps.revoke(pid,token).is_ok(){0}else{-13},
            EXIT=>{
                if i!=1 || self.stage!=7 || token!=0 || self.draws!=1 || self.caps.live()!=0 {fail("R04_DISPLAY_EXIT");}
                emit("display_call",format_args!(",\"pid\":{},\"root\":{},\"op\":{},\"result\":0",pid,root,op));
                self.retire(i,false);
                if self.memory.allocated()!=self.baseline {fail("R04_DISPLAY_BASELINE");}
                arch::stop_timer();
                emit("display_complete",format_args!(",\"baseline_frames\":{},\"final_frames\":{},\"live_caps\":0,\"draws\":1,\"ticks\":{}",self.baseline,self.memory.allocated(),self.ticks));
                crate::display::ready(self.layout)
            }
            _=>fail("R04_DISPLAY_ABI"),
        };
        let expected=match self.stage {0=>(0,DRAW,-13),2=>(1,DRAW,-14),3=>(1,DRAW,-22),4=>(1,DRAW,0),5=>(1,REVOKE,0),6=>(1,DRAW,-13),_=>fail("R04_DISPLAY_SEQUENCE")};
        if (i,op,result)!=expected {fail("R04_DISPLAY_RESULT");}
        self.stage+=1;
        emit("display_call",format_args!(",\"pid\":{},\"root\":{},\"op\":{},\"result\":{}",pid,root,op,result));
        self.frames[i].set_ax(result as u64);
        self.resume()
    }
}
