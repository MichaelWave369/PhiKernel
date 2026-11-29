//! Original deterministic loader/kernel handoff and kernel-channel policy.
use super::{
    fs::hash,
    image_manifest::{self as signed, Error, Manifest},
};
pub const MAX_KERNEL_IMAGE: usize = 320 * 1024;
pub const PART_BYTES: usize = 32768;
pub const KERNEL_FLOOR: u32 = 0x0180_036b;
pub const KERNEL_ROLLBACK_USAGE: u32 = 0x0180_036c;
pub const NORMAL: u64 = 1;
pub const RECOVERY: u64 = 2;
pub const AUTHORIZED_ROLLBACK: u64 = 3;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Context {
    pub magic: [u8; 8],
    pub version: u64,
    pub epoch: u64,
    pub floor: u64,
    pub flags: u64,
    pub purpose: u64,
    pub image_digest: [u8; 32],
    pub manifest_digest: [u8; 32],
    pub nonce: [u8; 16],
}
impl Context {
    pub const EMPTY: Self = Self {
        magic: [0; 8],
        version: 0,
        epoch: 0,
        floor: 0,
        flags: 0,
        purpose: 0,
        image_digest: [0; 32],
        manifest_digest: [0; 32],
        nonce: [0; 16],
    };
    pub fn validate(&self, epoch: u64, nonce: &[u8; 16], recovery: bool) -> Result<(), Error> {
        if self.magic != *b"PHIBCTX4"
            || self.version != 4
            || self.epoch != epoch
            || self.floor == 0
            || self.flags & !1 != 0
            || self.nonce != *nonce
            || self.image_digest == [0; 32]
            || self.manifest_digest == [0; 32]
        {
            return Err(Error::Shape);
        }
        match self.purpose {
            NORMAL if !recovery && self.flags == 0 && self.floor == self.epoch => Ok(()),
            RECOVERY if recovery && self.flags == 1 && self.epoch >= self.floor => Ok(()),
            AUTHORIZED_ROLLBACK if !recovery && self.flags == 1 && self.epoch < self.floor => {
                Ok(())
            }
            _ => Err(Error::Policy),
        }
    }
}
const _: () = assert!(core::mem::size_of::<Context>() == 128);
pub fn kernel_channel() -> [u8; 32] {
    hash(b"PhiKernel authenticated kernel channel v4")
}
pub fn recovery_channel() -> [u8; 32] {
    hash(b"PhiKernel independent recovery channel v4")
}
pub fn verify_kernel(raw: &[u8], image: &[u8], recovery: bool) -> Result<Manifest, Error> {
    let m = signed::authenticate(raw, image, &signed::DEVELOPMENT_ROOT)?;
    validate_pe(image)?;
    if m.kind != signed::KERNEL_IMAGE
        || m.uid != 0
        || m.rights != 0
        || m.length > MAX_KERNEL_IMAGE
        || m.identity
            != if recovery {
                recovery_channel()
            } else {
                kernel_channel()
            }
    {
        return Err(Error::Policy);
    }
    Ok(m)
}

/// Reject malformed PE applications before committing a new security epoch.
pub fn validate_pe(image: &[u8]) -> Result<(), Error> {
    fn word(v: &[u8], at: usize) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(
            v.get(at..at + 2).ok_or(Error::Image)?.try_into().unwrap(),
        ))
    }
    fn dword(v: &[u8], at: usize) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(
            v.get(at..at + 4).ok_or(Error::Image)?.try_into().unwrap(),
        ))
    }
    if image.len() < 256 || image.len() > MAX_KERNEL_IMAGE || image[..2] != *b"MZ" {
        return Err(Error::Image);
    }
    let pe = dword(image, 60)? as usize;
    if pe > image.len().saturating_sub(264)
        || image.get(pe..pe + 4) != Some(b"PE\0\0")
        || word(image, pe + 4)? != 0x8664
    {
        return Err(Error::Image);
    }
    let sections = word(image, pe + 6)? as usize;
    let optional = word(image, pe + 20)? as usize;
    let header = pe + 24;
    if !(1..=16).contains(&sections)
        || optional < 240
        || header + optional + sections * 40 > image.len()
        || word(image, header)? != 0x20b
        || word(image, header + 68)? != 10
    {
        return Err(Error::Image);
    }
    let virtual_size = dword(image, header + 56)? as usize;
    let headers = dword(image, header + 60)? as usize;
    let alignment = dword(image, header + 32)? as usize;
    let entry = dword(image, header + 16)? as usize;
    if virtual_size == 0
        || virtual_size > 16 * 1024 * 1024
        || headers > image.len()
        || alignment < 4096
        || !alignment.is_power_of_two()
        || dword(image, header + 120)? != 0
        || dword(image, header + 124)? != 0
    {
        return Err(Error::Policy);
    }
    let mut bounds = [(0usize, 0usize); 16];
    let mut executable = false;
    for n in 0..sections {
        let at = header + optional + n * 40;
        let size = dword(image, at + 8)? as usize;
        let address = dword(image, at + 12)? as usize;
        let raw_size = dword(image, at + 16)? as usize;
        let raw = dword(image, at + 20)? as usize;
        let flags = dword(image, at + 36)?;
        let end = address
            .checked_add(size.max(raw_size))
            .ok_or(Error::Image)?;
        if address < headers
            || address % alignment != 0
            || end > virtual_size
            || raw.checked_add(raw_size).is_none_or(|v| v > image.len())
            || flags & (1 << 29) != 0 && flags & (1 << 31) != 0
        {
            return Err(Error::Image);
        }
        if bounds[..n]
            .iter()
            .any(|&(low, high)| address < high && end > low)
        {
            return Err(Error::Image);
        }
        bounds[n] = (address, end);
        if flags & (1 << 29) != 0
            && entry >= address
            && entry < address + size
            && entry < address + raw_size
        {
            executable = true;
        }
    }
    if !executable {
        return Err(Error::Image);
    }
    Ok(())
}
pub fn authorize_kernel_rollback(
    raw: &[u8],
    floor: u64,
    usage: u64,
    nonce: &[u8; 16],
) -> Result<signed::Rollback, Error> {
    if raw.len() != 192 || raw[..8] != *b"PHIKRB04" || raw[104..128].iter().any(|&b| b != 0) {
        return Err(Error::Shape);
    }
    signed::signature(raw, b"PHI-KERN-RB-V4\0\0", &signed::DEVELOPMENT_ROOT)?;
    let number = |at| u64::from_le_bytes(raw[at..at + 8].try_into().unwrap());
    if number(8) != floor || number(16) != usage || raw[64..80] != *nonce {
        return Err(Error::Replay);
    }
    let epoch = number(24);
    if epoch == 0
        || epoch >= floor
        || number(80) != 1
        || usage.checked_add(1) != Some(number(88))
        || number(96) != 4
    {
        return Err(Error::Policy);
    }
    Ok(signed::Rollback {
        epoch,
        digest: raw[32..64].try_into().unwrap(),
        counter: usage,
        readonly: true,
    })
}
