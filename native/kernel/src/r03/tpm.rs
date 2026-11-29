//! Reference TPM 2.0 TIS transport and non-orderly monotonic NV counters.
//! This is a virtual-TPM trust boundary, not physical TPM qualification.
#[cfg(not(phikernel_boot_loader))]
use super::memory::Memory;
use crate::{emit, fail};
const FLOOR: u32 = 0x0180_0369;
const USAGE: u32 = 0x0180_036a;
const OWNER: u32 = 0x4000_0001;
const ATTRS: u32 = 0x0202_0012; // OWNERWRITE | COUNTER | OWNERREAD | NO_DA
pub struct Tpm {
    base: u64,
    pub floor: u64,
    pub usage: u64,
    floor_index: u32,
    usage_index: u32,
}
struct Command {
    bytes: [u8; 256],
    length: usize,
}
impl Command {
    fn new(code: u32, handles: &[u32], sessions: bool) -> Self {
        let mut c = Self {
            bytes: [0; 256],
            length: 0,
        };
        c.word(if sessions { 0x8002 } else { 0x8001 });
        c.dword(0);
        c.dword(code);
        for &handle in handles {
            c.dword(handle);
        }
        if sessions {
            c.dword(9);
            c.dword(0x4000_0009);
            c.word(0);
            c.byte(0);
            c.word(0);
        }
        c
    }
    fn byte(&mut self, v: u8) {
        self.bytes[self.length] = v;
        self.length += 1;
    }
    fn word(&mut self, v: u16) {
        for b in v.to_be_bytes() {
            self.byte(b);
        }
    }
    fn dword(&mut self, v: u32) {
        for b in v.to_be_bytes() {
            self.byte(b);
        }
    }
    fn finish(&mut self) -> &[u8] {
        self.bytes[2..6].copy_from_slice(&(self.length as u32).to_be_bytes());
        &self.bytes[..self.length]
    }
}
impl Tpm {
    fn read8(&self, at: u64) -> u8 {
        unsafe { ((self.base + at) as *const u8).read_volatile() }
    }
    fn write8(&self, at: u64, value: u8) {
        unsafe {
            ((self.base + at) as *mut u8).write_volatile(value);
        }
    }
    fn read32(&self, at: u64) -> u32 {
        unsafe { ((self.base + at) as *const u32).read_volatile() }
    }
    fn wait(&self, at: u64, mask: u8, want: u8) {
        for _ in 0..10_000_000 {
            if self.read8(at) & mask == want {
                return;
            }
            core::hint::spin_loop();
        }
        fail("R03_TPM_TIMEOUT");
    }
    fn burst(&self) -> usize {
        for _ in 0..10_000_000 {
            let n = ((self.read32(0x18) >> 8) & 0xffff) as usize;
            if n != 0 {
                return n;
            }
            core::hint::spin_loop();
        }
        fail("R03_TPM_BURST_TIMEOUT");
    }
    fn execute(&mut self, c: &mut Command, response: &mut [u8; 256]) -> Result<usize, u32> {
        self.write8(0x18, 0x40);
        self.wait(0x18, 0x40, 0x40);
        let command = c.finish();
        let mut at = 0;
        while at < command.len() {
            let n = self.burst().min(command.len() - at);
            for &b in &command[at..at + n] {
                self.write8(0x24, b);
            }
            at += n;
        }
        self.wait(0x18, 0x80, 0x80);
        if self.read8(0x18) & 8 != 0 {
            fail("R03_TPM_COMMAND_SHAPE");
        }
        self.write8(0x18, 0x20);
        self.wait(0x18, 0x90, 0x90);
        let mut at = 0;
        let mut length = 10;
        while at < length {
            let n = self.burst().min(length - at);
            for b in &mut response[at..at + n] {
                *b = self.read8(0x24);
            }
            at += n;
            if at == 10 {
                length = u32::from_be_bytes(response[2..6].try_into().unwrap()) as usize;
                if !(10..=256).contains(&length) {
                    fail("R03_TPM_RESPONSE_SIZE");
                }
            }
        }
        let code = u32::from_be_bytes(response[6..10].try_into().unwrap());
        self.write8(0x18, 0x40);
        emit(
            "r03_tpm_command",
            format_args!(
                ",\"command\":{},\"response\":{},\"bytes\":{}",
                u32::from_be_bytes(c.bytes[6..10].try_into().unwrap()),
                code,
                length
            ),
        );
        if code != 0 {
            Err(code)
        } else {
            Ok(length)
        }
    }
    fn increment(&mut self, index: u32) -> Result<(), u32> {
        self.execute(
            &mut Command::new(0x134, &[OWNER, index], true),
            &mut [0; 256],
        )
        .map(|_| ())
    }
    fn read_counter(&mut self, index: u32) -> Result<u64, u32> {
        let mut c = Command::new(0x14e, &[OWNER, index], true);
        c.word(8);
        c.word(0);
        let mut r = [0; 256];
        let size = self.execute(&mut c, &mut r)?;
        if size != 29
            || r[..2] != [0x80, 2]
            || u32::from_be_bytes(r[10..14].try_into().unwrap()) != 10
            || r[14..16] != [0, 8]
            || r[24..26] != [0; 2]
            || r[26] & !1 != 0
            || r[27..29] != [0; 2]
        {
            fail("R03_TPM_NV_RESPONSE");
        }
        Ok(u64::from_be_bytes(r[16..24].try_into().unwrap()))
    }
    fn counter(&mut self, index: u32, provision: bool) -> u64 {
        let mut public = [0; 256];
        match self.execute(&mut Command::new(0x169, &[index], false), &mut public) {
            Ok(length) => {
                if length < 26
                    || public[10..12] != [0, 14]
                    || u32::from_be_bytes(public[12..16].try_into().unwrap()) != index
                    || public[16..18] != [0, 11]
                    || u32::from_be_bytes(public[18..22].try_into().unwrap()) & !(1 << 29) != ATTRS
                    || public[22..26] != [0, 0, 0, 8]
                {
                    fail("R03_TPM_NV_POLICY");
                }
            }
            Err(0x18b) if provision => {
                let mut c = Command::new(0x12a, &[OWNER], true);
                c.word(0);
                c.word(14);
                c.dword(index);
                c.word(11);
                c.dword(ATTRS);
                c.word(0);
                c.word(8);
                self.execute(&mut c, &mut [0; 256])
                    .unwrap_or_else(|_| fail("R03_TPM_DEFINE"));
            }
            Err(_) => fail("R03_TPM_COUNTER_REQUIRED"),
        }
        match self.read_counter(index) {
            Ok(value) => value,
            Err(0x14a) if provision => {
                self.increment(index)
                    .unwrap_or_else(|_| fail("R03_TPM_INITIAL_INCREMENT"));
                self.read_counter(index)
                    .unwrap_or_else(|_| fail("R03_TPM_INITIAL_READ"))
            }
            _ => fail("R03_TPM_COUNTER_READ"),
        }
    }
    #[cfg(not(phikernel_boot_loader))]
    pub fn new(memory: &mut Memory, provision: bool) -> Self {
        Self::mapped(memory.mmio(0xfed4_0000), provision, FLOOR, USAGE)
    }
    /// Trusted callers must supply an already mapped TIS register page.
    pub fn mapped(base: u64, provision: bool, floor_index: u32, usage_index: u32) -> Self {
        let mut t = Self {
            base,
            floor: 0,
            usage: 0,
            floor_index,
            usage_index,
        };
        let id = t.read32(0xf00);
        if id == 0 || id == u32::MAX {
            fail("R03_TPM_REQUIRED");
        }
        t.wait(0, 0x80, 0x80);
        t.write8(0, 2);
        t.wait(0, 0x20, 0x20);
        let mut startup = Command::new(0x144, &[], false);
        startup.word(0);
        match t.execute(&mut startup, &mut [0; 256]) {
            Ok(_) | Err(0x100) => {}
            _ => fail("R03_TPM_STARTUP"),
        }
        t.floor = t.counter(floor_index, provision);
        t.usage = t.counter(usage_index, provision);
        emit("r03_tpm_state",format_args!(",\"floor\":{},\"rollback_usage\":{},\"nv_orderly\":false,\"disk_independent\":true,\"physical_tpm_qualified\":false",t.floor,t.usage));
        t
    }
    pub fn advance(&mut self, next: u64) -> Result<(), ()> {
        if self.floor.checked_add(1) != Some(next) {
            return Err(());
        }
        self.increment(self.floor_index).map_err(|_| ())?;
        let read = self.read_counter(self.floor_index).map_err(|_| ())?;
        if read != next {
            return Err(());
        }
        self.floor = read;
        emit(
            "r03_security_floor",
            format_args!(",\"floor\":{},\"counter_readback\":true", read),
        );
        Ok(())
    }
    pub fn consume(&mut self) -> Result<(), ()> {
        let next = self.usage.checked_add(1).ok_or(())?;
        self.increment(self.usage_index).map_err(|_| ())?;
        let read = self.read_counter(self.usage_index).map_err(|_| ())?;
        if read != next {
            return Err(());
        }
        self.usage = read;
        emit(
            "r03_rollback_consumed",
            format_args!(
                ",\"usage\":{},\"floor_unchanged\":{},\"readonly\":true",
                read, self.floor
            ),
        );
        Ok(())
    }
}
