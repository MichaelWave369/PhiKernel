//! Owned x86_64 descriptor tables, guarded stacks and full legacy FP/SIMD context.
use crate::{emit, fail};
use core::{
    arch::{asm, global_asm},
    mem::size_of,
};

pub const KERNEL_CS: u64 = 8;
pub const KERNEL_SS: u64 = 16;
pub const USER_CS: u64 = 27;
pub const USER_SS: u64 = 35;

#[repr(C, align(4096))]
pub struct Stack<const N: usize> {
    low: [u8; 4096],
    bytes: [u8; N],
    high: [u8; 4096],
}
impl<const N: usize> Stack<N> {
    const ZERO: Self = Self {
        low: [0; 4096],
        bytes: [0; N],
        high: [0; 4096],
    };
}
const BOOT_BYTES:usize=if cfg!(phikernel_r03) {262144} else {65536};
static mut BOOT: Stack<BOOT_BYTES> = Stack::ZERO;
static mut IRQ: Stack<32768> = Stack::ZERO;
static mut EXCEPTION: Stack<16384> = Stack::ZERO;
static mut EMERGENCY: Stack<8192> = Stack::ZERO;
#[no_mangle]
static mut PHI2_BOOT_TOP: u64 = 0;
#[no_mangle]
pub static mut PHI2_KERNEL_ROOT: u64 = 0;
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct Fx(pub [u8; 512]);
impl Fx {
    pub const ZERO: Self = Self([0; 512]);
}
#[no_mangle]
pub static mut PHI2_FX: Fx = Fx::ZERO;
static mut DEFAULT_FX: Fx = Fx::ZERO;

#[repr(C, align(16))]
struct Tss([u8; 104]);
static mut TSS: Tss = Tss([0; 104]);
static mut GDT: [u64; 7] = [0; 7];
#[repr(C, packed)]
struct Descriptor {
    limit: u16,
    base: u64,
}
#[repr(C, packed)]
#[derive(Clone, Copy)]
struct Gate {
    low: u16,
    selector: u16,
    ist: u8,
    flags: u8,
    middle: u16,
    high: u32,
    zero: u32,
}
impl Gate {
    const EMPTY: Self = Self {
        low: 0,
        selector: 0,
        ist: 0,
        flags: 0,
        middle: 0,
        high: 0,
        zero: 0,
    };
    fn new(address: usize, vector: usize) -> Self {
        Self {
            low: address as u16,
            selector: KERNEL_CS as u16,
            ist: if vector == 14 {
                1
            } else if vector == 8 || vector == 2 {
                2
            } else {
                0
            },
            flags: if vector == 128 { 0xee } else { 0x8e },
            middle: (address >> 16) as u16,
            high: (address >> 32) as u32,
            zero: 0,
        }
    }
}
static mut IDT: [Gate; 256] = [Gate::EMPTY; 256];

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Frame {
    pub regs: [u64; 15],
    pub vector: u64,
    pub error: u64,
    pub rip: u64,
    pub cs: u64,
    pub flags: u64,
    pub rsp: u64,
    pub ss: u64,
}
impl Frame {
    pub const EMPTY: Self = Self {
        regs: [0; 15],
        vector: 0,
        error: 0,
        rip: 0,
        cs: 0,
        flags: 2,
        rsp: 0,
        ss: 0,
    };
    pub fn ax(&self) -> u64 {
        self.regs[14]
    }
    pub fn set_ax(&mut self, value: u64) {
        self.regs[14] = value;
    }
    pub fn arg0(&self) -> u64 {
        self.regs[8]
    } // rdi
    pub fn arg1(&self) -> u64 {
        self.regs[9]
    } // rsi
    pub fn arg2(&self) -> u64 {
        self.regs[12]
    } // rdx
}
#[repr(C)]
pub struct Return {
    pub frame: *const Frame,
    pub root: u64,
    pub fx: *const Fx,
}
const _: () = {
    assert!(size_of::<Frame>() == 176);
    assert!(core::mem::offset_of!(Frame, rip) == 136);
    assert!(core::mem::offset_of!(Return, fx) == 16);
    assert!(size_of::<Fx>() == 512 && core::mem::align_of::<Fx>() == 16);
};
static mut RETURN: Return = Return {
    frame: core::ptr::null(),
    root: 0,
    fx: core::ptr::null(),
};
static mut APIC: usize = 0;
static mut PROBE_ADDRESS: u64 = u64::MAX;
static mut PROBE_COUNT: usize = 0;

global_asm!(
    r#"
    .globl phi2_load_gdt
phi2_load_gdt:
    lgdt [rcx]
    push 8
    lea rax, [rip + 2f]
    push rax
    retfq
2:
    mov ax, 16
    mov ds, ax
    mov es, ax
    mov ss, ax
    xor eax, eax
    mov fs, ax
    mov gs, ax
    mov ax, 40
    ltr ax
    ret
    .globl phi2_switch_boot
phi2_switch_boot:
    mov rsp, [rip + PHI2_BOOT_TOP]
    and rsp, -16
    xor ebp, ebp
    sub rsp, 32
    call phi2_main_rust
    ud2
    .macro PHI2_PUSH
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
    .endm
    .globl phi2_trap_common
phi2_trap_common:
    PHI2_PUSH
    mov rcx, rsp
    mov rdx, cr3
    mov rax, [rip + PHI2_KERNEL_ROOT]
    test rax, rax
    jz 2f
    mov cr3, rax
2:
    lea rax, [rip + PHI2_FX]
    fxsave64 [rax]
    sub rsp, 32
    call phi2_trap_rust
    jmp phi2_resume
    .macro PHI2_VECTOR name, vector, error
    .globl \name
\name:
    .if \error == 0
    push 0
    .endif
    push \vector
    jmp phi2_trap_common
    .endm
    PHI2_VECTOR phi2_divide, 0, 0
    PHI2_VECTOR phi2_debug, 1, 0
    PHI2_VECTOR phi2_nmi, 2, 0
    PHI2_VECTOR phi2_break, 3, 0
    PHI2_VECTOR phi2_invalid, 6, 0
    PHI2_VECTOR phi2_device, 7, 0
    PHI2_VECTOR phi2_double, 8, 1
    PHI2_VECTOR phi2_tss, 10, 1
    PHI2_VECTOR phi2_segment, 11, 1
    PHI2_VECTOR phi2_stack, 12, 1
    PHI2_VECTOR phi2_protection, 13, 1
    PHI2_VECTOR phi2_page, 14, 1
    PHI2_VECTOR phi2_float, 16, 0
    PHI2_VECTOR phi2_alignment, 17, 1
    PHI2_VECTOR phi2_simd, 19, 0
    PHI2_VECTOR phi2_control, 21, 1
    PHI2_VECTOR phi2_timer, 32, 0
    PHI2_VECTOR phi2_keyboard, 49, 0
    PHI2_VECTOR phi3_storage_irq, 65, 0
    PHI2_VECTOR phi3_network_irq, 66, 0
    PHI2_VECTOR phi3_input_irq, 67, 0
    PHI2_VECTOR phi2_syscall, 128, 0
    PHI2_VECTOR phi2_default, 254, 0
    .globl phi2_spurious
phi2_spurious:
    iretq
    .globl phi2_launch
phi2_launch:
    mov rax, rcx
    .globl phi2_resume
phi2_resume:
    mov rcx, [rax + 16]
    fxrstor64 [rcx]
    mov rdx, [rax + 8]
    mov rsp, [rax]
    mov cr3, rdx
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
    add rsp, 16
    iretq
    .globl phi2_read_probe
phi2_read_probe:
    mov rax, [rcx]
    .globl phi2_read_resume
phi2_read_resume:
    ret
    .globl phi2_idle
phi2_idle:
    sti
    hlt
    jmp phi2_idle
"#
);

extern "efiapi" {
    fn phi2_load_gdt(descriptor: *const Descriptor);
    pub fn phi2_switch_boot() -> !;
    pub fn phi2_launch(value: *const Return) -> !;
    fn phi2_read_probe(address: u64);
    fn phi2_read_resume();
    fn phi2_idle();
    fn phi2_divide();
    fn phi2_debug();
    fn phi2_nmi();
    fn phi2_break();
    fn phi2_invalid();
    fn phi2_device();
    fn phi2_double();
    fn phi2_tss();
    fn phi2_segment();
    fn phi2_stack();
    fn phi2_protection();
    fn phi2_page();
    fn phi2_float();
    fn phi2_alignment();
    fn phi2_simd();
    fn phi2_control();
    fn phi2_timer();
    fn phi2_keyboard();
    fn phi2_syscall();
    fn phi2_default();
    fn phi2_spurious();
}

pub fn guards() -> [u64; 8] {
    let b = core::ptr::addr_of!(BOOT) as u64;
    let i = core::ptr::addr_of!(IRQ) as u64;
    let e = core::ptr::addr_of!(EXCEPTION) as u64;
    let d = core::ptr::addr_of!(EMERGENCY) as u64;
    [
        b,
        b + 4096 + BOOT_BYTES as u64,
        i,
        i + 4096 + 32768,
        e,
        e + 4096 + 16384,
        d,
        d + 4096 + 8192,
    ]
}
pub fn boot_top() -> u64 {
    core::ptr::addr_of!(BOOT) as u64 + 4096 + BOOT_BYTES as u64
}
pub fn setup() {
    // SAFETY: static loader-owned tables/stacks, CPU0, interrupts remain disabled.
    unsafe {
        let tss = core::ptr::addr_of_mut!(TSS).cast::<u8>();
        tss.add(4)
            .cast::<u64>()
            .write_unaligned(core::ptr::addr_of!(IRQ) as u64 + 4096 + 32768);
        tss.add(36)
            .cast::<u64>()
            .write_unaligned(core::ptr::addr_of!(EXCEPTION) as u64 + 4096 + 16384);
        tss.add(44)
            .cast::<u64>()
            .write_unaligned(core::ptr::addr_of!(EMERGENCY) as u64 + 4096 + 8192);
        tss.add(102).cast::<u16>().write_unaligned(104); // no user I/O bitmap, deny all ports
        let base = tss as u64;
        let gd = core::ptr::addr_of_mut!(GDT).cast::<u64>();
        for (i, value) in [
            0,
            0x00af9a000000ffff,
            0x00cf92000000ffff,
            0x00affa000000ffff,
            0x00cff2000000ffff,
            103 | (base & 0xffffff) << 16 | 0x89 << 40 | ((base >> 24) & 255) << 56,
            base >> 32,
        ]
        .iter()
        .enumerate()
        {
            gd.add(i).write(*value);
        }
        PHI2_BOOT_TOP = boot_top();
        phi2_load_gdt(&Descriptor {
            limit: (size_of::<[u64; 7]>() - 1) as u16,
            base: gd as u64,
        });
        let mut cr0: u64;
        let mut cr4: u64;
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack));
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
        if cr4 & ((1 << 12) | (1 << 17)) != 0 {
            fail("R02_PAGING_MODE");
        }
        cr0 = (cr0 & !((1 << 2) | (1 << 3))) | (1 << 1) | (1 << 5) | (1 << 16);
        cr4 = (cr4 | (1 << 9) | (1 << 10)) & !((1 << 18) | (1 << 16)); // legacy FP/SIMD; no AVX or FSGSBASE
        asm!("mov cr0, {}", in(reg) cr0, options(nostack));
        asm!("mov cr4, {}", in(reg) cr4, options(nostack));
        for msr in [0xc0000100, 0xc0000101, 0xc0000102] {
            crate::arch::write_msr(msr, 0);
        }
        asm!(
            "fninit",
            "fldz",
            "fldz",
            "fldz",
            "fldz",
            "fldz",
            "fldz",
            "fldz",
            "fldz",
            "fninit",
            "pxor xmm0, xmm0",
            "pxor xmm1, xmm1",
            "pxor xmm2, xmm2",
            "pxor xmm3, xmm3",
            "pxor xmm4, xmm4",
            "pxor xmm5, xmm5",
            "pxor xmm6, xmm6",
            "pxor xmm7, xmm7",
            "pxor xmm8, xmm8",
            "pxor xmm9, xmm9",
            "pxor xmm10, xmm10",
            "pxor xmm11, xmm11",
            "pxor xmm12, xmm12",
            "pxor xmm13, xmm13",
            "pxor xmm14, xmm14",
            "pxor xmm15, xmm15",
            options(nostack)
        );
        let mxcsr = 0x1f80u32;
        asm!("ldmxcsr [{}]", in(reg) &mxcsr, options(nostack));
        asm!("fxsave64 [{}]", in(reg) core::ptr::addr_of_mut!(DEFAULT_FX), options(nostack));
        let handlers = [
            (0, phi2_divide as *const ()),
            (1, phi2_debug as *const ()),
            (2, phi2_nmi as *const ()),
            (3, phi2_break as *const ()),
            (6, phi2_invalid as *const ()),
            (7, phi2_device as *const ()),
            (8, phi2_double as *const ()),
            (10, phi2_tss as *const ()),
            (11, phi2_segment as *const ()),
            (12, phi2_stack as *const ()),
            (13, phi2_protection as *const ()),
            (14, phi2_page as *const ()),
            (16, phi2_float as *const ()),
            (17, phi2_alignment as *const ()),
            (19, phi2_simd as *const ()),
            (21, phi2_control as *const ()),
            (32, phi2_timer as *const ()),
            (128, phi2_syscall as *const ()),
        ];
        let idt = core::ptr::addr_of_mut!(IDT).cast::<Gate>();
        for vector in 0..256 {
            idt.add(vector)
                .write(Gate::new(phi2_default as *const () as usize, vector));
        }
        for (vector, handler) in handlers {
            idt.add(vector).write(Gate::new(handler as usize, vector));
        }
        if crate::MODE=="r04-input-client" {idt.add(49).write(Gate::new(phi2_keyboard as *const () as usize,49));}
        idt.add(255)
            .write(Gate::new(phi2_spurious as *const () as usize, 255));
        asm!("lidt [{}]", in(reg) &Descriptor { limit: 4095, base: idt as u64 }, options(nostack));
    }
}

pub fn activate(root: u64) {
    // SAFETY: verified owned supervisor hierarchy with current code/stack mapped.
    unsafe {
        let efer = crate::arch::read_msr(0xc0000080);
        crate::arch::write_msr(0xc0000080, efer | (1 << 11));
        PHI2_KERNEL_ROOT = root;
        asm!("mov cr3, {}", in(reg) root, options(nostack));
    }
}
pub fn evidence() {
    let mut descriptor = Descriptor { limit: 0, base: 0 };
    let (rsp, tr, cs): (u64, u16, u16);
    // SAFETY: read-only architectural evidence.
    unsafe {
        asm!("sgdt [{}]", in(reg) &mut descriptor, options(nostack));
        asm!("mov {}, rsp", out(reg) rsp, options(nomem, nostack));
        asm!("str ax", out("ax") tr, options(nomem, nostack));
        asm!("mov ax, cs", out("ax") cs, options(nomem, nostack));
    }
    let base = descriptor.base;
    if base != core::ptr::addr_of!(GDT) as u64
        || tr != 40
        || cs != 8
        || rsp >= boot_top()
        || rsp < boot_top() - BOOT_BYTES as u64
    {
        fail("R02_OWNED_TABLE_STACK_EVIDENCE");
    }
    emit("owned_context", format_args!(",\"gdtr\":{},\"tr\":{},\"cs\":{},\"rsp\":{},\"stack_low\":{},\"stack_high\":{},\"guard_pages\":8,\"firmware_stack\":false,\"firmware_gdt\":false",base,tr,cs,rsp,boot_top()-BOOT_BYTES as u64,boot_top()));
}
pub fn return_to(frame: *const Frame, root: u64, fx: *const Fx) -> *const Return {
    // SAFETY: descriptor consumed before next interrupt; interrupts are disabled.
    unsafe {
        core::ptr::addr_of_mut!(RETURN).write(Return { frame, root, fx });
    }
    core::ptr::addr_of!(RETURN)
}
pub fn default_fx() -> Fx {
    unsafe { DEFAULT_FX }
}
pub fn saved_fx() -> Fx {
    unsafe { PHI2_FX }
}
pub fn trap_stack(frame: *const Frame, vector: u64) -> bool {
    let (low, length) = if vector == 14 {
        (core::ptr::addr_of!(EXCEPTION) as u64 + 4096, 16384)
    } else if vector == 8 || vector == 2 {
        (core::ptr::addr_of!(EMERGENCY) as u64 + 4096, 8192)
    } else {
        (core::ptr::addr_of!(IRQ) as u64 + 4096, 32768)
    };
    let pointer = frame as u64;
    pointer >= low && pointer + size_of::<Frame>() as u64 <= low + length
}
pub fn idle_frame() -> Frame {
    Frame {
        rip: phi2_idle as *const () as u64,
        cs: KERNEL_CS,
        ss: KERNEL_SS,
        rsp: boot_top(),
        flags: 0x202,
        ..Frame::EMPTY
    }
}
pub fn guard_probe(address: u64) {
    let before = unsafe { PROBE_COUNT };
    unsafe {
        PROBE_ADDRESS = address;
        phi2_read_probe(address);
    }
    if unsafe { PROBE_ADDRESS } != u64::MAX || unsafe { PROBE_COUNT } != before + 1 {
        fail("R02_STACK_GUARD");
    }
}
pub fn kernel_fault(frame: &mut Frame, address: u64) -> bool {
    let expected = unsafe { PROBE_ADDRESS };
    if frame.vector == 14
        && frame.error == 0
        && frame.rip == phi2_read_probe as *const () as u64
        && address == expected
    {
        let fp = frame as *mut Frame as u64;
        let low = core::ptr::addr_of!(EXCEPTION) as u64 + 4096;
        if fp < low || fp + size_of::<Frame>() as u64 > low + 16384 {
            fail("R02_IST_NOT_OWNED");
        }
        frame.rip = phi2_read_resume as *const () as u64;
        unsafe {
            PROBE_ADDRESS = u64::MAX;
            PROBE_COUNT += 1;
        }
        emit(
            "stack_guard",
            format_args!(
                ",\"address\":{},\"error\":0,\"ist\":1,\"recovered\":true",
                address
            ),
        );
        return true;
    }
    false
}
pub fn start_timer() {
    // SAFETY: reference QEMU xAPIC only; kernel owns MMIO and interrupts.
    unsafe {
        let value = crate::arch::read_msr(0x1b);
        if value & (1 << 10) != 0 || value & 0xfffff000 != 0xfee00000 {
            fail("R02_APIC_PROFILE");
        }
        APIC = 0xfee00000;
        crate::arch::write_msr(0x1b, value | (1 << 11));
        crate::io::out8(0x21, 255);
        crate::io::out8(0xa1, 255);
        let write = |offset: usize, value: u32| ((APIC + offset) as *mut u32).write_volatile(value);
        for offset in [0x320, 0x330, 0x340, 0x350, 0x360, 0x370] {
            write(offset, 1 << 16);
        }
        write(0x80, 0);
        write(0xf0, 0x1ff);
        write(0x3e0, 3);
        write(0x320, (1 << 17) | 32);
        write(0x380, if crate::MODE=="r04-input-client" {1_000_000} else {100_000});
    }
}
pub fn timer_eoi() {
    unsafe {
        ((APIC + 0xb0) as *mut u32).write_volatile(0);
    }
}
/// Observe the reference xAPIC's pending and in-service bits for one vector.
#[cfg(phikernel_r03)]
pub fn device_irq_state(vector: u16) -> (bool, bool) {
    if !matches!(vector, 65 | 66 | 67) {
        fail("R03_IRQ_VECTOR_BOUND");
    }
    unsafe {
        let offset = (vector as usize / 32) * 16;
        let bit = 1u32 << (vector % 32);
        let pending = ((APIC + 0x200 + offset) as *const u32).read_volatile() & bit != 0;
        let in_service = ((APIC + 0x100 + offset) as *const u32).read_volatile() & bit != 0;
        (pending, in_service)
    }
}
pub fn stop_timer() {
    unsafe {
        ((APIC + 0x320) as *mut u32).write_volatile(1 << 16);
        ((APIC + 0x380) as *mut u32).write_volatile(0);
    }
}
#[cfg(phikernel_r03)]
pub fn install_device_irqs() {
    extern "efiapi" { fn phi3_storage_irq(); fn phi3_network_irq(); fn phi3_input_irq(); }
    unsafe {
        let idt=core::ptr::addr_of_mut!(IDT).cast::<Gate>();
        for (vector,handler) in [(65,phi3_storage_irq as *const()),(66,phi3_network_irq as *const()),(67,phi3_input_irq as *const())] {
            idt.add(vector).write(Gate::new(handler as usize,vector));
        }
    }
}
#[cfg(phikernel_r03)]
pub fn timer_interval(count:u32) {
    if !(10000..=10000000).contains(&count) { fail("R03_TIMER_BOUND"); }
    unsafe { ((APIC+0x380) as *mut u32).write_volatile(count); }
}
