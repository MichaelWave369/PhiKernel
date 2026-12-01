//! Single-CPU x86_64 exception and local-APIC test mechanisms.
//! Controlled fault recovery is limited to exact compiled probe instruction sites.
use crate::{emit, fail, io};
use core::{
    arch::{asm, global_asm},
    sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};

#[derive(Clone, Copy)]
#[repr(C, packed)]
struct Gate {
    low: u16,
    selector: u16,
    ist: u8,
    attributes: u8,
    middle: u16,
    high: u32,
    reserved: u32,
}
impl Gate {
    const EMPTY: Self = Self {
        low: 0,
        selector: 0,
        ist: 0,
        attributes: 0,
        middle: 0,
        high: 0,
        reserved: 0,
    };
    fn new(address: usize, selector: u16) -> Self {
        Self {
            low: address as u16,
            selector,
            ist: 0,
            attributes: 0x8e,
            middle: (address >> 16) as u16,
            high: (address >> 32) as u32,
            reserved: 0,
        }
    }
}
#[repr(C, packed)]
struct Idtr {
    limit: u16,
    base: u64,
}
static mut IDT: [Gate; 256] = [Gate::EMPTY; 256];
static FAULT_ACTIVE: AtomicBool = AtomicBool::new(false);
static FAULT_ADDRESS: AtomicU64 = AtomicU64::new(0);
static FAULT_RIP: AtomicU64 = AtomicU64::new(0);
static RECOVERY_RIP: AtomicU64 = AtomicU64::new(0);
static FAULT_ERROR: AtomicU64 = AtomicU64::new(0);
static FAULT_KIND: AtomicUsize = AtomicUsize::new(0);
static FAULT_COUNT: AtomicUsize = AtomicUsize::new(0);
static TICKS: AtomicU64 = AtomicU64::new(0);
static APIC_BASE: AtomicUsize = AtomicUsize::new(0);

// Interrupt gates save every integer register and reserve Win64 shadow space.
// The UEFI Rust target disables floating-point/SIMD generation; no SIMD task exists.
global_asm!(
    r#"
    .macro PHI_SAVE
    cld
    push rax
    push rcx
    push rdx
    push rbx
    push rbp
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
    mov rcx, rsp
    sub rsp, 40
    .endm
    .macro PHI_RESTORE
    add rsp, 40
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    pop rdx
    pop rcx
    pop rax
    add rsp, 8
    iretq
    .endm
    .globl phi_page_fault
phi_page_fault:
    PHI_SAVE
    call phi_page_fault_rust
    PHI_RESTORE
    .globl phi_exception_no_error
phi_exception_no_error:
    push 0
    .globl phi_exception_error
phi_exception_error:
    PHI_SAVE
    call phi_exception_rust
    ud2
    .globl phi_timer
phi_timer:
    push 0
    PHI_SAVE
    call phi_timer_rust
    PHI_RESTORE
    .globl phi_keyboard_irq
phi_keyboard_irq:
    push 0
    PHI_SAVE
    call phi_keyboard_irq_rust
    PHI_RESTORE
    .globl phi_spurious
phi_spurious:
    iretq
    .globl phi_read_probe
phi_read_probe:
    mov rax, [rcx]
    .globl phi_read_resume
phi_read_resume:
    ret
    .globl phi_write_probe
phi_write_probe:
    mov [rcx], rdx
    .globl phi_write_resume
phi_write_resume:
    ret
    .globl phi_execute_probe
phi_execute_probe:
    jmp rcx
    .globl phi_execute_resume
phi_execute_resume:
    ret
"#
);

extern "efiapi" {
    fn phi_page_fault();
    fn phi_exception_no_error();
    fn phi_exception_error();
    fn phi_timer();
    fn phi_keyboard_irq();
    fn phi_spurious();
    fn phi_read_probe(address: *const u64);
    fn phi_read_resume();
    fn phi_write_probe(address: *mut u64, value: u64);
    fn phi_write_resume();
    fn phi_execute_probe(address: usize);
    fn phi_execute_resume();
}

#[repr(C)]
struct ExceptionFrame {
    registers: [u64; 15],
    error: u64,
    rip: u64,
    cs: u64,
    flags: u64,
    rsp: u64,
    ss: u64,
}

pub fn install_idt() {
    let selector: u16;
    // SAFETY: kernel owns the IDT after firmware handoff; interrupts remain disabled.
    unsafe {
        asm!("mov ax, cs", out("ax") selector, options(nomem, nostack, preserves_flags));
        let idt = core::ptr::addr_of_mut!(IDT).cast::<Gate>();
        for vector in 0..256 {
            let handler = if [8, 10, 11, 12, 13, 14, 17, 21, 29, 30].contains(&vector) {
                phi_exception_error as *const () as usize
            } else {
                phi_exception_no_error as *const () as usize
            };
            idt.add(vector).write(Gate::new(handler, selector));
        }
        idt.add(14)
            .write(Gate::new(phi_page_fault as *const () as usize, selector));
        idt.add(32)
            .write(Gate::new(phi_timer as *const () as usize, selector));
        if crate::MODE == "r04-keyboard-irq" {
            idt.add(49).write(Gate::new(phi_keyboard_irq as *const () as usize,selector));
        }
        idt.add(255)
            .write(Gate::new(phi_spurious as *const () as usize, selector));
        let descriptor = Idtr {
            limit: (256 * core::mem::size_of::<Gate>() - 1) as u16,
            base: idt as u64,
        };
        asm!("lidt [{}]", in(reg) &descriptor, options(nostack, preserves_flags));
    }
}

#[no_mangle]
extern "efiapi" fn phi_exception_rust(_frame: *mut ExceptionFrame) -> ! {
    fail("UNEXPECTED_CPU_EXCEPTION")
}

#[no_mangle]
extern "efiapi" fn phi_page_fault_rust(frame: *mut ExceptionFrame) {
    let address: u64;
    // SAFETY: stub supplies an aligned saved frame, exclusively owned during this interrupt.
    let frame = unsafe { &mut *frame };
    unsafe {
        asm!("mov {}, cr2", out(reg) address, options(nomem, nostack, preserves_flags));
    }
    if !FAULT_ACTIVE.swap(false, Ordering::SeqCst)
        || address != FAULT_ADDRESS.load(Ordering::SeqCst)
        || frame.rip != FAULT_RIP.load(Ordering::SeqCst)
        || frame.error != FAULT_ERROR.load(Ordering::SeqCst)
        || frame.cs & 3 != 0
    {
        emit(
            "unexpected_page_fault",
            format_args!(
                ",\"address\":{},\"error\":{},\"rip\":{}",
                address, frame.error, frame.rip
            ),
        );
        fail("UNEXPECTED_PAGE_FAULT");
    }
    let kind = match FAULT_KIND.load(Ordering::SeqCst) {
        1 => "guard",
        2 => "write_protect",
        3 => "no_execute",
        _ => fail("FAULT_KIND"),
    };
    frame.rip = RECOVERY_RIP.load(Ordering::SeqCst);
    FAULT_COUNT.fetch_add(1, Ordering::SeqCst);
    emit(
        "page_fault",
        format_args!(
            ",\"kind\":\"{}\",\"address\":{},\"error\":{},\"recovered\":true",
            kind, address, frame.error
        ),
    );
}

pub fn fault_probe(kind: usize, address: u64) {
    let (rip, recovery, error) = match kind {
        1 => (
            phi_read_probe as *const () as u64,
            phi_read_resume as *const () as u64,
            0,
        ),
        2 => (
            phi_write_probe as *const () as u64,
            phi_write_resume as *const () as u64,
            3,
        ),
        3 => (address, phi_execute_resume as *const () as u64, 17),
        _ => fail("INVALID_FAULT_PROBE"),
    };
    let before = FAULT_COUNT.load(Ordering::SeqCst);
    FAULT_KIND.store(kind, Ordering::SeqCst);
    FAULT_ADDRESS.store(address, Ordering::SeqCst);
    FAULT_RIP.store(rip, Ordering::SeqCst);
    RECOVERY_RIP.store(recovery, Ordering::SeqCst);
    FAULT_ERROR.store(error, Ordering::SeqCst);
    FAULT_ACTIVE.store(true, Ordering::SeqCst);
    // SAFETY: controlled probes intentionally fault. Recovery permits only the exact instruction/error/address above.
    unsafe {
        match kind {
            1 => phi_read_probe(address as *const u64),
            2 => phi_write_probe(address as *mut u64, 0xdead_beef),
            3 => phi_execute_probe(address as usize),
            _ => unreachable!(),
        }
    }
    if FAULT_ACTIVE.load(Ordering::SeqCst) || FAULT_COUNT.load(Ordering::SeqCst) != before + 1 {
        fail("MEMORY_PERMISSION_NOT_ENFORCED");
    }
}

pub unsafe fn read_msr(register: u32) -> u64 {
    let (low, high): (u32, u32);
    // SAFETY: caller has verified that this architectural MSR exists.
    unsafe {
        asm!("rdmsr", in("ecx") register, out("eax") low, out("edx") high, options(nomem, nostack));
    }
    ((high as u64) << 32) | low as u64
}
pub unsafe fn write_msr(register: u32, value: u64) {
    // SAFETY: caller owns this architectural control register and validates supported bits.
    unsafe {
        asm!("wrmsr", in("ecx") register, in("eax") value as u32, in("edx") (value >> 32) as u32, options(nostack));
    }
}

#[no_mangle]
extern "efiapi" fn phi_timer_rust(_frame: *mut ExceptionFrame) {
    TICKS.fetch_add(1, Ordering::SeqCst);
    // SAFETY: validated local xAPIC EOI register, mapped supervisor-only and non-executable.
    unsafe {
        core::ptr::write_volatile((APIC_BASE.load(Ordering::SeqCst) + 0xb0) as *mut u32, 0);
    }
}

pub fn timer_probe() {
    // SAFETY: QEMU xAPIC reference platform, CPU APIC feature checked before this function.
    unsafe {
        let value = read_msr(0x1b);
        if value & (1 << 10) != 0 {
            fail("X2APIC_NOT_SUPPORTED");
        }
        let base = (value & 0xffff_f000) as usize;
        if base != 0xfee0_0000 {
            fail("APIC_BASE_NOT_SUPPORTED");
        }
        write_msr(0x1b, value | (1 << 11));
        APIC_BASE.store(base, Ordering::SeqCst);
        io::out8(0x21, 0xff);
        io::out8(0xa1, 0xff);
        let write = |offset: usize, value: u32| {
            core::ptr::write_volatile((base + offset) as *mut u32, value)
        };
        for offset in [0x320, 0x330, 0x340, 0x350, 0x360, 0x370] {
            write(offset, 1 << 16);
        }
        write(0x80, 0); // task priority permits the timer vector
        write(0xf0, 0x100 | 255); // software-enable xAPIC; own spurious gate
        write(0x3e0, 3); // divide by 16
        write(0x320, (1 << 17) | 32); // periodic local timer
        write(0x380, 100_000);
        while TICKS.load(Ordering::SeqCst) < 8 {
            asm!("sti", "hlt", "cli", options(nostack));
        }
        write(0x320, 1 << 16);
        write(0x380, 0);
    }
    emit(
        "timer_probe",
        format_args!(
            ",\"source\":\"xAPIC\",\"ticks\":{},\"idt_owned\":true,\"preemptive_scheduler\":false",
            TICKS.load(Ordering::SeqCst)
        ),
    );
}

/** Reuse the already-qualified owned xAPIC timer for bounded input waits. */
pub fn input_clock_start() -> u64 {
    if !matches!(crate::MODE,"r04-keyboard" | "r04-keyboard-irq" | "r04-pointer") || APIC_BASE.load(Ordering::SeqCst) != 0xfee00000 {
        fail("R04_INPUT_CLOCK");
    }
    unsafe {
        (0xfee00320 as *mut u32).write_volatile((1<<17)|32);
        (0xfee00380 as *mut u32).write_volatile(1_000_000);
    }
    TICKS.load(Ordering::SeqCst)
}
pub fn input_clock_now() -> u64 { TICKS.load(Ordering::SeqCst) }
pub fn input_clock_wait() {
    unsafe { asm!("sti","hlt","cli",options(nostack)); }
}
pub fn input_clock_stop() {
    unsafe {
        (0xfee00320 as *mut u32).write_volatile(1<<16);
        (0xfee00380 as *mut u32).write_volatile(0);
    }
}

const KBD_VECTOR:u32=49;
const IOAPIC:u64=0xfec00000;
static KBD_ARMED:AtomicBool=AtomicBool::new(false);
static KBD_RECEIVED:AtomicUsize=AtomicUsize::new(0);
static KBD_CONSUMED:AtomicUsize=AtomicUsize::new(0);
static KBD_BYTES:[AtomicUsize;12]=[const {AtomicUsize::new(0)};12];
fn ioapic_read(reg:u32)->u32 {
    unsafe {(IOAPIC as *mut u32).write_volatile(reg);((IOAPIC+0x10) as *const u32).read_volatile()}
}
fn ioapic_write(reg:u32,value:u32) {
    unsafe {(IOAPIC as *mut u32).write_volatile(reg);((IOAPIC+0x10) as *mut u32).write_volatile(value);}
}
fn apic_read(offset:usize)->u32 {
    unsafe {((APIC_BASE.load(Ordering::SeqCst)+offset) as *const u32).read_volatile()}
}
fn keyboard_isr()->bool {apic_read(0x100+(KBD_VECTOR as usize/32)*16)&(1<<(KBD_VECTOR%32))!=0}
fn keyboard_irr()->bool {apic_read(0x200+(KBD_VECTOR as usize/32)*16)&(1<<(KBD_VECTOR%32))!=0}
pub fn keyboard_irq_start() {
    if !matches!(crate::MODE,"r04-keyboard-irq" | "r04-input-client") || KBD_ARMED.load(Ordering::SeqCst)
        || KBD_RECEIVED.load(Ordering::SeqCst)!=0 || KBD_CONSUMED.load(Ordering::SeqCst)!=0 {
        fail("R04_KBD_IRQ_STATE");
    }
    let version=ioapic_read(1);
    let last=(version>>16)&255;
    if last!=23 || !matches!(version&255,0x11|0x20) {fail("R04_IOAPIC_PROFILE");}
    for pin in 0..=last {
        let reg=0x10+pin*2;
        ioapic_write(reg,ioapic_read(reg)|(1<<16));
        if ioapic_read(reg)&(1<<16)==0 {fail("R04_IOAPIC_MASK");}
    }
    let dest=apic_read(0x20)&0xff000000;
    if keyboard_isr() || keyboard_irr() {fail("R04_KBD_IRQ_PENDING");}
    ioapic_write(0x13,dest);
    KBD_ARMED.store(true,Ordering::SeqCst);
    ioapic_write(0x12,KBD_VECTOR);
    if ioapic_read(0x13)!=dest || ioapic_read(0x12)&!((1<<12)|(1<<14))!=KBD_VECTOR {
        fail("R04_KBD_IRQ_ROUTE");
    }
    if unsafe{io::in8(0x21)}!=255 || unsafe{io::in8(0xa1)}!=255 {fail("R04_KBD_PIC_MASK");}
    emit("keyboard_irq_route",format_args!(",\"gsi\":1,\"vector\":49,\"destination\":{},\"pins\":24,\"edge\":true,\"active_high\":true,\"pic_masked\":true",dest>>24));
}
#[no_mangle]
extern "efiapi" fn phi_keyboard_irq_rust(frame:*mut ExceptionFrame) {
    if unsafe{(*frame).cs}&3!=0 {fail("R04_KBD_IRQ_IDENTITY");}
    keyboard_irq_capture();
}
pub fn keyboard_client_apic() {
    if crate::MODE!="r04-input-client" {fail("R04_INPUT_APIC");}
    APIC_BASE.store(0xfee00000,Ordering::SeqCst);
}
pub fn keyboard_irq_capture() {
    if !KBD_ARMED.load(Ordering::SeqCst) || !keyboard_isr() {
        fail("R04_KBD_IRQ_IDENTITY");
    }
    let status=unsafe{io::in8(0x64)};
    if status&1==0 || status&0xe0!=0 {fail("R04_KBD_IRQ_STATUS");}
    let byte=unsafe{io::in8(0x60)};
    let index=KBD_RECEIVED.load(Ordering::SeqCst);
    if index>=KBD_BYTES.len() {fail("R04_KBD_IRQ_OVERFLOW");}
    KBD_BYTES[index].store((usize::from(status)<<8)|usize::from(byte),Ordering::SeqCst);
    unsafe{((APIC_BASE.load(Ordering::SeqCst)+0xb0) as *mut u32).write_volatile(0);}
    if keyboard_isr() {fail("R04_KBD_IRQ_EOI");}
    KBD_RECEIVED.store(index+1,Ordering::SeqCst);
}
pub fn keyboard_irq_pop()->Option<u8> {
        let index=KBD_CONSUMED.load(Ordering::SeqCst);
        if index<KBD_RECEIVED.load(Ordering::SeqCst) {
            let packed=KBD_BYTES[index].load(Ordering::SeqCst);
            KBD_CONSUMED.store(index+1,Ordering::SeqCst);
            emit("keyboard_irq_byte",format_args!(",\"index\":{},\"vector\":49,\"scan\":{},\"status\":{},\"isr\":true,\"eoi_clear\":true",index,packed&255,packed>>8));
            return Some((packed&255) as u8);
        }
        None
}
pub fn keyboard_irq_receive(deadline:u64)->u8 {
    loop {
        if let Some(scan)=keyboard_irq_pop(){return scan;}
        if input_clock_now()>=deadline {fail("R04_KBD_IRQ_TIMEOUT");}
        input_clock_wait();
    }
}
pub fn keyboard_irq_mask() {
    ioapic_write(0x12,KBD_VECTOR|(1<<16));
    if ioapic_read(0x12)&!((1<<12)|(1<<14))!=(KBD_VECTOR|(1<<16))
        || keyboard_irr() || keyboard_isr()
        || KBD_RECEIVED.load(Ordering::SeqCst)!=12 || KBD_CONSUMED.load(Ordering::SeqCst)!=12 {
        fail("R04_KBD_IRQ_RETIRE");
    }
    KBD_ARMED.store(false,Ordering::SeqCst);
}
pub fn keyboard_irq_retired() {
    if KBD_ARMED.load(Ordering::SeqCst) || keyboard_irr() || keyboard_isr()
        || ioapic_read(0x12)&(1<<16)==0 {fail("R04_KBD_IRQ_RETIRE");}
    emit("keyboard_irq_retired",format_args!(",\"vector\":49,\"received\":{},\"consumed\":{},\"masked\":true,\"pending\":false,\"in_service\":false,\"controller_irq_disabled\":true",KBD_RECEIVED.load(Ordering::SeqCst),KBD_CONSUMED.load(Ordering::SeqCst)));
}
