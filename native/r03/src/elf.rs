//! Checked ELF64 static executable loader contract. No interpreter or shared objects.
pub const MAX_SEGMENTS: usize = 8;
pub const BASE: u64 = super::protocol::USER_BASE;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Header,
    Range,
    Permission,
    Overlap,
    Entry,
}
#[derive(Clone, Copy, Debug)]
pub struct Segment {
    pub address: u64,
    pub offset: usize,
    pub file_size: usize,
    pub memory_size: usize,
    pub flags: u32,
}
impl Segment {
    const EMPTY: Self = Self {
        address: 0,
        offset: 0,
        file_size: 0,
        memory_size: 0,
        flags: 0,
    };
}
pub struct Executable {
    pub entry: u64,
    pub segments: [Segment; MAX_SEGMENTS],
    pub count: usize,
}
fn u16at(v: &[u8], at: usize) -> Result<u16, Error> {
    Ok(u16::from_le_bytes(
        v.get(at..at + 2)
            .ok_or(Error::Header)?
            .try_into()
            .map_err(|_| Error::Header)?,
    ))
}
fn u32at(v: &[u8], at: usize) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(
        v.get(at..at + 4)
            .ok_or(Error::Header)?
            .try_into()
            .map_err(|_| Error::Header)?,
    ))
}
fn u64at(v: &[u8], at: usize) -> Result<u64, Error> {
    Ok(u64::from_le_bytes(
        v.get(at..at + 8)
            .ok_or(Error::Header)?
            .try_into()
            .map_err(|_| Error::Header)?,
    ))
}
pub fn inspect(bytes: &[u8]) -> Result<Executable, Error> {
    if bytes.len() < 64
        || bytes.len() > 2 * 1024 * 1024
        || bytes[..7] != [127, b'E', b'L', b'F', 2, 1, 1]
        || u16at(bytes, 16)? != 2
        || u16at(bytes, 18)? != 62
        || u32at(bytes, 20)? != 1
        || u16at(bytes, 52)? != 64
        || u16at(bytes, 54)? != 56
    {
        return Err(Error::Header);
    }
    let entry = u64at(bytes, 24)?;
    let start = usize::try_from(u64at(bytes, 32)?).map_err(|_| Error::Range)?;
    let count = u16at(bytes, 56)? as usize;
    if count == 0
        || count > 16
        || start
            .checked_add(count * 56)
            .is_none_or(|end| end > bytes.len())
    {
        return Err(Error::Range);
    }
    let mut exe = Executable {
        entry,
        segments: [Segment::EMPTY; MAX_SEGMENTS],
        count: 0,
    };
    for i in 0..count {
        let at = start + i * 56;
        let kind = u32at(bytes, at)?;
        if kind == 2 || kind == 3 {
            return Err(Error::Header);
        }
        if kind != 1 {
            continue;
        }
        if exe.count == MAX_SEGMENTS {
            return Err(Error::Range);
        }
        let flags = u32at(bytes, at + 4)?;
        let offset = u64at(bytes, at + 8)?;
        let address = u64at(bytes, at + 16)?;
        let file = u64at(bytes, at + 32)?;
        let memory = u64at(bytes, at + 40)?;
        let align = u64at(bytes, at + 48)?;
        if flags & !7 != 0 || flags & 4 == 0 || flags & 3 == 3 {
            return Err(Error::Permission);
        }
        if align != 4096
            || address & 4095 != 0
            || offset & 4095 != 0
            || memory == 0
            || file > memory
            || offset
                .checked_add(file)
                .is_none_or(|end| end > bytes.len() as u64)
            || address < BASE + 4096
            || address
                .checked_add(memory)
                .is_none_or(|end| end > BASE + 0x70_0000)
        {
            return Err(Error::Range);
        }
        let last = (address + memory + 4095) & !4095;
        for old in &exe.segments[..exe.count] {
            if address < ((old.address + old.memory_size as u64 + 4095) & !4095)
                && old.address < last
            {
                return Err(Error::Overlap);
            }
        }
        exe.segments[exe.count] = Segment {
            address,
            offset: offset as usize,
            file_size: file as usize,
            memory_size: memory as usize,
            flags,
        };
        exe.count += 1;
    }
    if !exe.segments[..exe.count]
        .iter()
        .any(|s| s.flags & 1 != 0 && entry >= s.address && entry < s.address + s.file_size as u64)
    {
        return Err(Error::Entry);
    }
    Ok(exe)
}
