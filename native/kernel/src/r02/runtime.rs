//! Single-CPU, timer-preempted original user processes. Kernel requests are bounded
//! and non-preemptible; no host action or PhiOS authority is implied.
use super::{
    arch::{self, Frame, Fx},
    memory::{self, Memory, Space},
};
use crate::{emit, fail, io};
use phikernel_native::{
    mechanisms::{CapTable, Error, Lease, Scheduler, State, MAP_READ, MAP_WRITE, RECEIVE, SEND},
    memory::Frame as PhysicalFrame,
};

mod abi {
    include!(env!("PHI_ABI_RS"));
}
use abi::*;
const PROGRAM: &[u8] = include_bytes!(env!("PHI_USER_PROGRAM"));
const TASKS: usize = 8;
const BUDGET: u64 = 6;
static SECRET: u64 = 0x3690_5ec2_e7;

#[derive(Clone, Copy)]
enum Wait {
    None,
    Sleep(u64),
    Receive {
        token: u64,
        address: u64,
        capacity: usize,
        endpoint: u16,
    },
}
#[derive(Clone, Copy)]
struct Task {
    space: Space,
    frame: Frame,
    fx: Fx,
    lease: Option<Lease>,
    wait: Wait,
    armed: bool,
    reported: bool,
    checks: u64,
    marker: u64,
}
impl Task {
    const EMPTY: Self = Self {
        space: Space::EMPTY,
        frame: Frame::EMPTY,
        fx: Fx::ZERO,
        lease: None,
        wait: Wait::None,
        armed: false,
        reported: false,
        checks: 0,
        marker: 0,
    };
}
#[derive(Clone, Copy)]
struct Message {
    lease: Lease,
    owner: u64,
    length: usize,
}
struct Queue {
    messages: [Option<Message>; 4],
    count: usize,
}
impl Queue {
    const EMPTY: Self = Self {
        messages: [None; 4],
        count: 0,
    };
    fn pop(&mut self) -> Option<Message> {
        if self.count == 0 {
            return None;
        }
        let message = self.messages[0].take();
        for i in 1..self.count {
            self.messages[i - 1] = self.messages[i].take();
        }
        self.count -= 1;
        message
    }
}

pub struct Runtime {
    pub memory: Memory,
    tasks: [Task; TASKS],
    scheduler: Scheduler<TASKS>,
    caps: CapTable<32>,
    queues: [Queue; 2],
    current: Option<usize>,
    idle: Frame,
    idle_fx: Fx,
    baseline: usize,
    preemptions: u64,
    denials: u64,
    delivered: u64,
    faults: u64,
    shared: Option<PhysicalFrame>,
    shared_users: u8,
}
impl Runtime {
    pub fn new(memory: Memory) -> Self {
        let baseline = memory.allocated();
        Self {
            memory,
            tasks: [Task::EMPTY; TASKS],
            scheduler: Scheduler::new(),
            caps: CapTable::new(),
            queues: [Queue::EMPTY, Queue::EMPTY],
            current: None,
            idle: arch::idle_frame(),
            idle_fx: arch::default_fx(),
            baseline,
            preemptions: 0,
            denials: 0,
            delivered: 0,
            faults: 0,
            shared: None,
            shared_users: 0,
        }
    }
    pub fn initialize(&mut self) {
        let receive = self.caps.issue(100, 0, RECEIVE, u64::MAX).unwrap();
        let send = self.caps.issue(102, 0, SEND, u64::MAX).unwrap();
        let queue = self.caps.issue(102, 1, SEND, u64::MAX).unwrap();
        let expired = self.caps.issue(101, 1, SEND, 3).unwrap();
        let shared_read = self.caps.issue(100, 256, MAP_READ, u64::MAX).unwrap();
        let shared_write = self
            .caps
            .issue(102, 256, MAP_READ | MAP_WRITE, u64::MAX)
            .unwrap();
        let shared_fault = if crate::MODE == "r02-shared" {
            self.caps.issue(105, 256, MAP_READ, u64::MAX).unwrap()
        } else {
            0
        };
        self.shared = Some(self.memory.allocate(900).unwrap());
        for i in 0..TASKS {
            let owner = 100 + i as u64;
            let space = self
                .memory
                .create_space(owner, PROGRAM, i == 2)
                .unwrap_or_else(|_| fail("R02_PROCESS_OOM"));
            let lease = self.memory.heap_allocate(owner, 96).unwrap();
            let marker = 0x3690_0000 + i as u64 * 256;
            let identity = self
                .memory
                .heap_pointer(lease, owner)
                .unwrap()
                .cast::<u64>();
            unsafe {
                identity.write(owner);
                identity.add(1).write(space.root);
                identity.add(2).write(marker);
            }
            let mut data = [0u8; 288];
            for (offset, value) in [
                (0, i as u64),
                (8, owner),
                (16, 0x3690cafe),
                (24, send),
                (32, receive),
                (40, expired),
                (48, receive),
                (56, core::ptr::addr_of!(SECRET) as u64),
                (64, marker),
                (104, queue),
                (112, u64::from(crate::MODE == "r02-permissions")),
            ] {
                data[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
            }
            let shared_cap = match i {
                0 => shared_read,
                2 => shared_write,
                5 => shared_fault,
                _ => 0,
            };
            data[120..128].copy_from_slice(&shared_cap.to_le_bytes());
            data[116..120].copy_from_slice(&u32::from(crate::MODE == "r02-shared").to_le_bytes());
            data[88..92].copy_from_slice(&(0x1f80u32 | ((i as u32 & 1) << 13)).to_le_bytes());
            data[96..98].copy_from_slice(&(0x037fu16 | ((i as u16 & 1) << 10)).to_le_bytes());
            data[128..133].copy_from_slice(b"hello");
            data[136..140].copy_from_slice(b"echo");
            self.memory.copy_to(&space, memory::DATA, &data).unwrap();
            self.tasks[i] = Task {
                space,
                lease: Some(lease),
                marker,
                fx: arch::default_fx(),
                frame: Frame {
                    rip: memory::CODE,
                    cs: arch::USER_CS,
                    ss: arch::USER_SS,
                    rsp: memory::STACK_TOP,
                    flags: 0x202,
                    ..Frame::EMPTY
                },
                ..Task::EMPTY
            };
            self.scheduler.admit(i).unwrap();
            emit("process_admit",format_args!(",\"id\":{},\"owner\":{},\"root\":{},\"code\":{},\"stack_low\":{},\"stack_high\":{},\"pages\":{},\"state\":\"RUNNABLE\"",i,owner,space.root,memory::CODE,memory::STACK_LOW,memory::STACK_TOP,self.memory.owner_pages(owner)));
        }
        emit("scheduler_start",format_args!(",\"source\":\"xAPIC\",\"processes\":8,\"quantum_ticks\":1,\"budget_ticks\":{},\"kernel_preemptible\":false,\"smp\":false",BUDGET));
    }
    fn context_check(&mut self, i: usize) {
        let owner = self.tasks[i].space.owner;
        let identity = self
            .memory
            .heap_pointer(self.tasks[i].lease.unwrap(), owner)
            .unwrap()
            .cast::<u64>();
        if unsafe {
            identity.read() != owner
                || identity.add(1).read() != self.tasks[i].space.root
                || identity.add(2).read() != self.tasks[i].marker
        } {
            fail("R02_HEAP_IDENTITY_RECORD");
        }
        let task = &mut self.tasks[i];
        let f = &task.frame;
        let x = &task.fx.0;
        if f.cs != arch::USER_CS || f.ss != arch::USER_SS || f.flags & 0x3000 != 0 {
            fail("R02_PRIVILEGE_FRAME");
        }
        if !task.armed {
            return;
        }
        for (index, value) in [
            (0, 15),
            (1, 14),
            (2, 13),
            (3, 12),
            (4, 11),
            (5, 10),
            (6, 9),
            (7, 8),
        ] {
            if f.regs[index] != task.marker + value {
                fail("R02_GPR_PRESERVATION");
            }
        }
        if f.regs[10] != memory::DATA || f.regs[11] != task.marker {
            fail("R02_GPR_PRESERVATION");
        }
        let read64 = |at| u64::from_le_bytes(x[at..at + 8].try_into().unwrap());
        let mxcsr = u32::from_le_bytes(x[24..28].try_into().unwrap());
        let control = u16::from_le_bytes(x[0..2].try_into().unwrap());
        if read64(160) != task.marker
            || read64(400) != task.marker + 21
            || mxcsr != 0x1f80 | ((i as u32 & 1) << 13)
            || control != 0x037f | ((i as u16 & 1) << 10)
            || x[32..42] != [0, 0, 0, 0, 0, 0, 0, 128, 255, 63]
            || x[4] != 128
        {
            emit(
                "context_mismatch",
                format_args!(
                    ",\"id\":{},\"xmm0\":{},\"xmm15\":{},\"mxcsr\":{},\"fcw\":{},\"ftw\":{}",
                    i,
                    read64(160),
                    read64(400),
                    mxcsr,
                    control,
                    x[4]
                ),
            );
            fail("R02_FP_SIMD_PRESERVATION");
        }
        task.checks += 1;
    }
    pub fn trap(&mut self, source: &Frame, root: u64, address: u64) -> *const arch::Return {
        let previous = self.current;
        if let Some(i) = previous {
            if source.cs & 3 != 3
                || root != self.tasks[i].space.root
                || !arch::trap_stack(source, source.vector)
            {
                fail("R02_ACTUAL_CONTEXT_IDENTITY");
            }
            self.tasks[i].frame = *source;
            self.tasks[i].fx = arch::saved_fx();
            self.context_check(i);
            if source.vector == 128 || source.vector == 32 {
                if source.rip < memory::CODE
                    || source.rip >= memory::CODE + PROGRAM.len() as u64
                    || source.rsp < memory::STACK_LOW
                    || source.rsp > memory::STACK_TOP
                {
                    self.finish(i, true, "INVALID_RETURN_CONTEXT", 0);
                    return self.dispatch(previous, "invalid-context");
                }
                self.tasks[i].frame.flags = (source.flags & 0xcd5) | 0x202;
            }
        } else if source.cs != arch::KERNEL_CS || source.vector != 32 || root != self.memory.root {
            fail("R02_UNEXPECTED_KERNEL_TRAP");
        }
        match source.vector {
            32 => {
                arch::timer_eoi();
                self.scheduler
                    .tick(previous)
                    .unwrap_or_else(|_| fail("R02_STARVATION_ACCOUNTING"));
                if self.scheduler.ticks > 128 {
                    fail("R02_WATCHDOG");
                }
                for i in 0..TASKS {
                    if let Wait::Sleep(until) = self.tasks[i].wait {
                        if self.scheduler.ticks >= until
                            && self.scheduler.states[i] == State::Blocked
                        {
                            self.tasks[i].wait = Wait::None;
                            self.scheduler.ready(i).unwrap();
                            emit(
                                "process_wake",
                                format_args!(
                                    ",\"id\":{},\"tick\":{},\"reason\":\"SLEEP\"",
                                    i, self.scheduler.ticks
                                ),
                            );
                        }
                    }
                }
                if let Some(i) = previous {
                    if self.scheduler.cpu[i] >= BUDGET {
                        self.finish(i, false, "CPU_BUDGET", 0);
                    } else {
                        self.scheduler.ready(i).unwrap();
                        self.preemptions += 1;
                    }
                }
                self.dispatch(previous, "timer")
            }
            128 => {
                let i = previous.unwrap_or_else(|| fail("R02_KERNEL_SYSCALL"));
                if self.syscall(i) {
                    self.return_task(i)
                } else {
                    self.dispatch(previous, "syscall")
                }
            }
            vector => {
                let i = previous.unwrap_or_else(|| fail("R02_KERNEL_EXCEPTION"));
                let permissions = crate::MODE == "r02-permissions";
                let expected = match i {
                    3 => {
                        vector == 14
                            && source.error == (if permissions { 7 } else { 5 })
                            && address == core::ptr::addr_of!(SECRET) as u64
                    }
                    4 => {
                        vector == 14
                            && source.error == 4
                            && address
                                == (if permissions {
                                    memory::STACK_LOW - 4096
                                } else if crate::MODE == "r02-shared" {
                                    memory::SHARED
                                } else {
                                    memory::FOREIGN
                                })
                    }
                    5 => {
                        vector == 14
                            && source.error
                                == (if permissions || crate::MODE == "r02-shared" {
                                    7
                                } else {
                                    21
                                })
                            && address
                                == (if permissions {
                                    memory::CODE
                                } else if crate::MODE == "r02-shared" {
                                    memory::SHARED
                                } else {
                                    memory::DATA + 128
                                })
                    }
                    6 => vector == 13 && source.error == 0,
                    _ => false,
                };
                emit("user_fault",format_args!(",\"id\":{},\"vector\":{},\"error\":{},\"address\":{},\"rip\":{},\"cs\":{},\"root\":{},\"expected\":{}",i,vector,source.error,address,source.rip,source.cs,root,expected));
                self.faults += 1;
                self.finish(i, true, "CPU_FAULT", 0);
                self.dispatch(previous, "fault")
            }
        }
    }
    pub fn dispatch(&mut self, previous: Option<usize>, reason: &str) -> *const arch::Return {
        if self
            .scheduler
            .states
            .iter()
            .all(|s| matches!(s, State::Terminated | State::Faulted))
        {
            self.complete();
        }
        let mask = self.scheduler.mask();
        self.current = self.scheduler.choose();
        let prev = previous.map_or(-1, |i| i as i64);
        let next = self.current.map_or(-1, |i| i as i64);
        emit(
            "dispatch",
            format_args!(
                ",\"previous\":{},\"next\":{},\"ready_mask\":{},\"tick\":{},\"reason\":\"{}\"",
                prev, next, mask, self.scheduler.ticks, reason
            ),
        );
        if let Some(i) = self.current {
            self.return_task(i)
        } else {
            arch::return_to(&self.idle, self.memory.root, &self.idle_fx)
        }
    }
    fn return_task(&self, i: usize) -> *const arch::Return {
        arch::return_to(
            &self.tasks[i].frame,
            self.tasks[i].space.root,
            &self.tasks[i].fx,
        )
    }
    fn errno(error: Error) -> i64 {
        match error {
            Error::Owner | Error::Permission => ERR_PERMISSION,
            Error::Expired => ERR_EXPIRED,
            Error::Revoked => ERR_REVOKED,
            Error::Exhausted => ERR_EXHAUSTED,
            Error::Invalid | Error::Stale | Error::State => ERR_BAD_HANDLE,
        }
    }
    fn syscall(&mut self, i: usize) -> bool {
        let f = self.tasks[i].frame;
        let number = f.ax();
        let a = f.arg0();
        let b = f.arg1();
        let c = f.arg2();
        let owner = self.tasks[i].space.owner;
        let result: i64;
        match number {
            SYS_EXIT => {
                // Process exit always reclaims and reschedules. The independent
                // reference verifier decides whether this workload passed.
                self.finish(i, false, "EXIT", a);
                return false;
            }
            SYS_YIELD => {
                self.tasks[i].frame.set_ax(0);
                self.scheduler.ready(i).unwrap();
                return false;
            }
            SYS_SLEEP => {
                if a == 0 || a > 16 {
                    result = ERR_INVALID;
                } else {
                    let until = self.scheduler.ticks + a;
                    self.tasks[i].wait = Wait::Sleep(until);
                    self.tasks[i].frame.set_ax(0);
                    self.scheduler.block(i).unwrap();
                    emit(
                        "process_block",
                        format_args!(
                            ",\"id\":{},\"tick\":{},\"until\":{},\"reason\":\"SLEEP\"",
                            i, self.scheduler.ticks, until
                        ),
                    );
                    return false;
                }
            }
            SYS_SEND => {
                result = self.send(i, a, b, c as usize);
            }
            SYS_RECEIVE => match self.caps.check(owner, a, RECEIVE, self.scheduler.ticks) {
                Err(e) => result = Self::errno(e),
                Ok(endpoint) => {
                    if c == 0
                        || c > 64
                        || self
                            .memory
                            .user_pointer(&self.tasks[i].space, b, c as usize, true)
                            .is_err()
                    {
                        result = ERR_POINTER;
                    } else if self.queues[endpoint as usize].count != 0 {
                        let message = self.queues[endpoint as usize].messages[0].unwrap();
                        if c < message.length as u64 {
                            result = ERR_INVALID;
                        } else {
                            let message = self.queues[endpoint as usize].pop().unwrap();
                            self.deliver(i, b, message);
                            result = message.length as i64;
                        }
                    } else {
                        self.tasks[i].wait = Wait::Receive {
                            token: a,
                            address: b,
                            capacity: c as usize,
                            endpoint,
                        };
                        self.scheduler.block(i).unwrap();
                        emit(
                            "process_block",
                            format_args!(
                                ",\"id\":{},\"tick\":{},\"until\":0,\"reason\":\"RECEIVE\"",
                                i, self.scheduler.ticks
                            ),
                        );
                        return false;
                    }
                }
            },
            SYS_REVOKE => {
                result = self.caps.revoke(owner, a).map_or_else(Self::errno, |_| 0);
            }
            SYS_LOOKUP => {
                let mut name = [0u8; 4];
                if b != 4
                    || self
                        .memory
                        .copy_from(&self.tasks[i].space, a, &mut name)
                        .is_err()
                {
                    result = ERR_POINTER;
                } else if name != *b"echo" || c == 0 || c > 3 {
                    result = ERR_PERMISSION;
                } else {
                    result = self
                        .caps
                        .find(owner, 0, c as u8, self.scheduler.ticks)
                        .map_or_else(Self::errno, |token| token as i64);
                }
            }
            SYS_MAP_SHARED => match self.caps.check(owner, a, MAP_READ, self.scheduler.ticks) {
                Err(e) => result = Self::errno(e),
                Ok(256) => {
                    let writable = self
                        .caps
                        .check(owner, a, MAP_WRITE, self.scheduler.ticks)
                        .is_ok();
                    match self.memory.map_shared(
                        &self.tasks[i].space,
                        self.shared.unwrap().address(),
                        writable,
                    ) {
                        Err(_) => result = ERR_INVALID,
                        Ok(address) => {
                            self.shared_users |= 1 << i;
                            result = address as i64;
                            emit("shared_map",format_args!(",\"id\":{},\"address\":{},\"writable\":{},\"root\":{},\"capability_checked\":true",i,address,writable,self.tasks[i].space.root));
                        }
                    }
                }
                _ => result = ERR_PERMISSION,
            },
            SYS_ALLOCATE => {
                if a != 4096 || b != 4096 {
                    result = ERR_INVALID;
                } else {
                    result = self
                        .memory
                        .user_allocate(&mut self.tasks[i].space)
                        .map_or(ERR_EXHAUSTED, |p| p as i64);
                }
            }
            SYS_RELEASE => {
                result = self
                    .memory
                    .user_release(&mut self.tasks[i].space, a)
                    .map_or(ERR_INVALID, |_| 0);
            }
            SYS_ARM => {
                if self.tasks[i].armed {
                    result = ERR_INVALID;
                } else {
                    self.tasks[i].armed = true;
                    self.context_check(i);
                    result = 0;
                    emit("ring3_entry",format_args!(",\"id\":{},\"cs\":{},\"ss\":{},\"root\":{},\"rip\":{},\"rsp\":{},\"gpr_fp_simd_checked\":true",i,f.cs,f.ss,self.tasks[i].space.root,f.rip,f.rsp));
                }
            }
            SYS_TICKS => {
                result = self.scheduler.cpu[i] as i64;
            }
            SYS_REPORT => {
                let mut bytes = [0u8; 8];
                self.memory
                    .copy_from(&self.tasks[i].space, memory::DATA + 72, &mut bytes)
                    .unwrap();
                let progress = u64::from_le_bytes(bytes);
                if a != 0x369 || i > 2 || self.scheduler.cpu[i] < 4 || progress == 0 {
                    fail("R02_FALSE_USER_REPORT");
                }
                self.tasks[i].reported = true;
                result = 0;
                emit(
                    "user_report",
                    format_args!(
                        ",\"id\":{},\"cpu_ticks\":{},\"progress\":{},\"context_checks\":{}",
                        i, self.scheduler.cpu[i], progress, self.tasks[i].checks
                    ),
                );
            }
            _ => {
                result = ERR_UNSUPPORTED;
            }
        }
        if number != SYS_TICKS && number != SYS_ARM && number != SYS_REPORT {
            emit(
                "syscall",
                format_args!(
                    ",\"id\":{},\"number\":{},\"result\":{},\"tick\":{}",
                    i, number, result, self.scheduler.ticks
                ),
            );
        }
        if result < 0 {
            self.denials += 1;
        }
        self.tasks[i].frame.set_ax(result as u64);
        true
    }
    fn send(&mut self, sender: usize, token: u64, address: u64, length: usize) -> i64 {
        let owner = self.tasks[sender].space.owner;
        let endpoint = match self.caps.check(owner, token, SEND, self.scheduler.ticks) {
            Ok(e) => e,
            Err(e) => return Self::errno(e),
        };
        if length == 0 || length > 64 {
            return ERR_INVALID;
        }
        let mut bytes = [0u8; 64];
        if self
            .memory
            .copy_from(&self.tasks[sender].space, address, &mut bytes[..length])
            .is_err()
        {
            return ERR_POINTER;
        }
        let mut receiver = None;
        for i in 0..TASKS {
            if self.scheduler.states[i] == State::Blocked {
                if let Wait::Receive {
                    token,
                    address: _,
                    capacity,
                    endpoint: waiting,
                } = self.tasks[i].wait
                {
                    if waiting == endpoint
                        && capacity >= length
                        && self
                            .caps
                            .check(
                                self.tasks[i].space.owner,
                                token,
                                RECEIVE,
                                self.scheduler.ticks,
                            )
                            .is_ok()
                    {
                        receiver = Some(i);
                        break;
                    }
                }
            }
        }
        if receiver.is_none() && self.queues[endpoint as usize].count == 4 {
            return ERR_QUEUE_FULL;
        }
        let lease = match self.memory.heap_allocate(owner, length) {
            Ok(l) => l,
            Err(_) => return ERR_EXHAUSTED,
        };
        let ptr = self.memory.heap_pointer(lease, owner).unwrap();
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, length);
        }
        let message = Message {
            lease,
            owner,
            length,
        };
        if let Some(i) = receiver {
            let Wait::Receive { address, .. } = self.tasks[i].wait else {
                fail("R02_IPC_WAIT_STATE");
            };
            self.deliver(i, address, message);
            self.tasks[i].wait = Wait::None;
            self.tasks[i].frame.set_ax(length as u64);
            self.scheduler.ready(i).unwrap();
            emit(
                "process_wake",
                format_args!(
                    ",\"id\":{},\"tick\":{},\"reason\":\"IPC\"",
                    i, self.scheduler.ticks
                ),
            );
        } else {
            let q = &mut self.queues[endpoint as usize];
            q.messages[q.count] = Some(message);
            q.count += 1;
        }
        length as i64
    }
    fn deliver(&mut self, i: usize, address: u64, message: Message) {
        let ptr = self
            .memory
            .heap_pointer(message.lease, message.owner)
            .unwrap();
        let bytes = unsafe { core::slice::from_raw_parts(ptr, message.length) };
        self.memory
            .copy_to(&self.tasks[i].space, address, bytes)
            .unwrap();
        self.memory
            .heap_release(message.lease, message.owner)
            .unwrap();
        self.delivered += 1;
        emit(
            "ipc_delivery",
            format_args!(
                ",\"receiver\":{},\"sender\":{},\"bytes\":{},\"tick\":{}",
                i,
                message.owner - 100,
                message.length,
                self.scheduler.ticks
            ),
        );
    }
    fn finish(&mut self, i: usize, fault: bool, reason: &str, code: u64) {
        let owner = self.tasks[i].space.owner;
        let pages = self.memory.owner_pages(owner);
        let heap_pages = self.tasks[i]
            .space
            .heap_frames
            .iter()
            .filter(|p| p.is_some())
            .count();
        let shared_removed = u8::from(self.shared_users & (1 << i) != 0);
        self.scheduler.finish(i, fault).unwrap();
        self.memory.destroy_space(&mut self.tasks[i].space);
        self.shared_users &= !(1 << i);
        if let Some(lease) = self.tasks[i].lease.take() {
            self.memory.heap_release(lease, owner).unwrap();
        }
        let revoked = self.caps.cleanup(owner);
        let mut messages = 0;
        for queue in &mut self.queues {
            let mut kept = [None; 4];
            let mut count = 0;
            while let Some(message) = queue.pop() {
                if message.owner == owner {
                    self.memory.heap_release(message.lease, owner).unwrap();
                    messages += 1;
                } else {
                    kept[count] = Some(message);
                    count += 1;
                }
            }
            queue.messages = kept;
            queue.count = count;
        }
        if self.memory.owner_pages(owner) != 0 {
            fail("R02_PROCESS_FRAME_LEAK");
        }
        self.tasks[i].wait = Wait::None;
        self.current = None;
        emit("process_finish",format_args!(",\"id\":{},\"state\":\"{}\",\"reason\":\"{}\",\"code\":{},\"tick\":{},\"cpu_ticks\":{},\"blocked_ticks\":{},\"pages_reclaimed\":{},\"user_heap_pages\":{},\"caps_removed\":{},\"messages_reclaimed\":{},\"shared_removed\":{},\"context_checks\":{}",i,self.scheduler.states[i].name(),reason,code,self.scheduler.ticks,self.scheduler.cpu[i],self.scheduler.blocked[i],pages,heap_pages,revoked,messages,shared_removed,self.tasks[i].checks));
    }
    fn complete(&mut self) -> ! {
        arch::stop_timer();
        if self.shared_users != 0 {
            fail("R02_SHARED_LEAK");
        }
        self.memory
            .release(self.shared.take().unwrap(), 900)
            .unwrap();
        for i in 0..3 {
            if !self.tasks[i].reported || self.scheduler.states[i] != State::Terminated {
                fail("R02_HEALTHY_TASK_LOST");
            }
        }
        if self.faults != 4
            || self.scheduler.cpu[7] != BUDGET
            || self.preemptions < 6
            || self.delivered != 1
            || self.scheduler.idle_ticks == 0
            || self.memory.allocated() != self.baseline
            || self.memory.heap_used() != 0
            || self.caps.live() != 0
            || self.queues.iter().any(|q| q.count != 0)
        {
            fail("R02_FINAL_ACCOUNTING");
        }
        let frame = self.memory.allocate(999).unwrap();
        for offset in 0..4096 {
            if unsafe { (frame.address() as *const u8).add(offset).read_volatile() } != 0 {
                fail("R02_RECLAIM_WIPE");
            }
        }
        self.memory.release(frame, 999).unwrap();
        let total: u64 = self.scheduler.cpu.iter().sum();
        if total + self.scheduler.idle_ticks != self.scheduler.ticks {
            fail("R02_CPU_ACCOUNT_SUM");
        }
        super::storage::probe();
        emit("scheduler_summary",format_args!(",\"ticks\":{},\"cpu_ticks\":{},\"idle_ticks\":{},\"preemptions\":{},\"max_ready_wait\":{},\"starvation_bound\":8,\"faults_contained\":4,\"healthy_completed\":3,\"denials\":{}",self.scheduler.ticks,total,self.scheduler.idle_ticks,self.preemptions,self.scheduler.max_ready_wait,self.denials));
        emit("resource_summary",format_args!(",\"baseline_frames\":{},\"final_frames\":{},\"heap_live\":{},\"caps_live\":{},\"messages_live\":0,\"shared_live\":0,\"reused_frame_zero\":true",self.baseline,self.memory.allocated(),self.memory.heap_used(),self.caps.live()));
        emit("r02_ready",format_args!(",\"matter\":true,\"time\":true,\"minimal_boundaries\":true,\"cpl\":3,\"hardware_qualified\":false,\"release_qualified\":false"));
        io::exit(0x10)
    }
}
