//! Only the declared QEMU reference platform is supported. All port I/O stays here.
use core::{arch::asm, fmt};

pub unsafe fn out8(port: u16, value: u8) {
    // SAFETY: caller owns this hardware port in the single-CPU reference profile.
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags));
    }
}
pub unsafe fn in8(port: u16) -> u8 {
    let value;
    // SAFETY: caller owns this hardware port.
    unsafe {
        asm!("in al, dx", in("dx") port, out("al") value, options(nomem, nostack, preserves_flags));
    }
    value
}
pub unsafe fn out16(port: u16, value: u16) {
    // SAFETY: caller owns this hardware port.
    unsafe {
        asm!("out dx, ax", in("dx") port, in("ax") value, options(nomem, nostack, preserves_flags));
    }
}
pub unsafe fn in16(port: u16) -> u16 {
    let value;
    // SAFETY: caller owns this hardware port in the reference profile.
    unsafe {
        asm!("in ax, dx",in("dx")port,out("ax")value,options(nomem,nostack,preserves_flags));
    }
    value
}
pub unsafe fn out32(port: u16, value: u32) {
    // SAFETY: caller owns this hardware port in the reference profile.
    unsafe {
        asm!("out dx, eax",in("dx")port,in("eax")value,options(nomem,nostack,preserves_flags));
    }
}
pub unsafe fn in32(port: u16) -> u32 {
    let value;
    // SAFETY: caller owns this hardware port in the reference profile.
    unsafe {
        asm!("in eax, dx",in("dx")port,out("eax")value,options(nomem,nostack,preserves_flags));
    }
    value
}

pub fn init_serial() {
    // SAFETY: COM1 is reserved for the kernel on the QEMU-only profile.
    unsafe {
        out8(0x3f9, 0);
        out8(0x3fb, 0x80);
        out8(0x3f8, 1);
        out8(0x3f9, 0);
        out8(0x3fb, 3);
        out8(0x3fa, 0xc7);
        out8(0x3fc, 0x0b);
    }
}

pub struct Serial;
impl fmt::Write for Serial {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for byte in text.bytes() {
            let mut ready = false;
            for _ in 0..100_000 {
                // SAFETY: COM1 line-status read; bounded even if device is absent.
                if unsafe { in8(0x3fd) } & 0x20 != 0 {
                    ready = true;
                    break;
                }
                core::hint::spin_loop();
            }
            if !ready {
                return Err(fmt::Error);
            }
            // SAFETY: COM1 transmission after ready indication.
            unsafe {
                out8(0x3f8, byte);
            }
        }
        Ok(())
    }
}

/// A fresh runner challenge binds the transcript to this invocation, not an attestation.
pub fn boot_nonce() -> Option<[u8; 32]> {
    // SAFETY: QEMU fw_cfg PIO interface, firmware profile reserves ports 0x510/511.
    unsafe {
        out16(0x510, 0x19);
        let mut count = 0u32;
        for _ in 0..4 {
            count = (count << 8) | in8(0x511) as u32;
        }
        if count > 256 {
            return None;
        }
        for _ in 0..count {
            let mut entry = [0u8; 64];
            for b in &mut entry {
                *b = in8(0x511);
            }
            let name = b"opt/phikernel/nonce";
            if entry[8..8 + name.len()] != name[..] || entry[8 + name.len()] != 0 {
                continue;
            }
            let size = u32::from_be_bytes(entry[..4].try_into().ok()?);
            if size != 32 && size != 33 {
                return None;
            }
            out16(0x510, u16::from_be_bytes(entry[4..6].try_into().ok()?));
            let mut result = [0; 32];
            for b in &mut result {
                *b = in8(0x511);
                if !b.is_ascii_hexdigit() {
                    return None;
                }
            }
            if size == 33 && in8(0x511) != 0 {
                return None;
            }
            return Some(result);
        }
    }
    None
}

pub fn exit(code: u32) -> ! {
    // SAFETY: test-only isa-debug-exit; no firmware/runtime service is called.
    unsafe {
        asm!("out dx, eax", in("dx") 0xf4u16, in("eax") code, options(nomem, nostack));
    }
    loop {
        // SAFETY: deterministic halted state when debug-exit is unavailable.
        unsafe {
            asm!("cli", "hlt", options(nomem, nostack));
        }
    }
}

pub struct BootSetting {
    bytes: [u8; 64],
    length: usize,
}
impl BootSetting {
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}
/// Separate bounded reference-case selector. It does not alter nonce parsing.
pub fn boot_setting(name: &[u8]) -> Option<BootSetting> {
    if name.is_empty() || name.len() > 55 {
        return None;
    }
    unsafe {
        out16(0x510, 0x19);
        let mut count = 0u32;
        for _ in 0..4 {
            count = count << 8 | in8(0x511) as u32;
        }
        if count > 256 {
            return None;
        }
        for _ in 0..count {
            let mut entry = [0u8; 64];
            for b in &mut entry {
                *b = in8(0x511);
            }
            if entry[8..8 + name.len()] != *name || entry[8 + name.len()] != 0 {
                continue;
            }
            let length = u32::from_be_bytes(entry[..4].try_into().ok()?) as usize;
            if length == 0 || length > 64 {
                return None;
            }
            out16(0x510, u16::from_be_bytes(entry[4..6].try_into().ok()?));
            let mut bytes = [0; 64];
            for b in &mut bytes[..length] {
                *b = in8(0x511);
            }
            let length = if bytes[length - 1] == 0 {
                length - 1
            } else {
                length
            };
            if length == 0
                || !bytes[..length]
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
            {
                return None;
            }
            return Some(BootSetting { bytes, length });
        }
    }
    None
}

/// Exact binary boot input; caller bounds the accepted object and authenticates it.
pub fn boot_file(name: &[u8], out: &mut [u8]) -> Option<usize> {
    if name.is_empty() || name.len() > 55 || out.len() > 4096 {
        return None;
    }
    unsafe {
        out16(0x510, 0x19);
        let mut count = 0u32;
        for _ in 0..4 {
            count = count << 8 | in8(0x511) as u32;
        }
        if count > 256 {
            return None;
        }
        for _ in 0..count {
            let mut e = [0; 64];
            for b in &mut e {
                *b = in8(0x511);
            }
            if e[8..8 + name.len()] != *name || e[8 + name.len()] != 0 {
                continue;
            }
            let n = u32::from_be_bytes(e[..4].try_into().ok()?) as usize;
            if n == 0 || n > out.len() {
                return None;
            }
            out16(0x510, u16::from_be_bytes(e[4..6].try_into().ok()?));
            for b in &mut out[..n] {
                *b = in8(0x511);
            }
            return Some(n);
        }
    }
    None
}

/// Bounded read-only bytes from an explicitly provided reference boot package.
/// These bytes are untrusted input; signatures are checked before boot activation.
pub fn boot_file_range(
    name: &[u8],
    offset: usize,
    out: &mut [u8],
    maximum: usize,
) -> Option<(usize, usize)> {
    if name.is_empty() || name.len() > 55 || out.len() > 4096 || maximum > 512 * 1024 {
        return None;
    }
    unsafe {
        out16(0x510, 0x19);
        let mut count = 0u32;
        for _ in 0..4 {
            count = count << 8 | in8(0x511) as u32;
        }
        if count > 256 {
            return None;
        }
        for _ in 0..count {
            let mut e = [0; 64];
            for b in &mut e {
                *b = in8(0x511);
            }
            if e[8..8 + name.len()] != *name || e[8 + name.len()] != 0 {
                continue;
            }
            let total = u32::from_be_bytes(e[..4].try_into().ok()?) as usize;
            if total == 0 || total > maximum || offset > total {
                return None;
            }
            out16(0x510, u16::from_be_bytes(e[4..6].try_into().ok()?));
            for _ in 0..offset {
                in8(0x511);
            }
            let n = out.len().min(total - offset);
            for b in &mut out[..n] {
                *b = in8(0x511);
            }
            return Some((total, n));
        }
    }
    None
}
