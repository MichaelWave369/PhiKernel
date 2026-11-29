#![no_std]
#![no_main]
use phikernel_native_r03::{
    fs::{self, Error, Handles, Snapshot},
    image_manifest::{BLOCK, FS_WRITE},
};
use phikernel_native_services::{self as u, p};
static mut STATES: [Snapshot; 2] = [Snapshot::EMPTY, Snapshot::EMPTY];
static mut WIRE: [u8; fs::SNAPSHOT_BYTES] = [0; fs::SNAPSHOT_BYTES];
static mut DRIVER: u64 = 0;
static mut REQUEST: u64 = 0xb000_0000_0000_0000;
fn state(index: usize) -> &'static mut Snapshot {
    unsafe {
        &mut *core::ptr::addr_of_mut!(STATES)
            .cast::<Snapshot>()
            .add(index)
    }
}
fn wire() -> &'static mut [u8; fs::SNAPSHOT_BYTES] {
    unsafe { &mut *core::ptr::addr_of_mut!(WIRE) }
}
fn block(operation: u64, sector: u64, bytes: &mut [u8; 512]) -> Result<(), Error> {
    for _ in 0..4 {
        let cap = unsafe {
            if DRIVER == 0 {
                loop {
                    match u::lookup(0) {
                        Ok(c) => {
                            DRIVER = c;
                            break;
                        }
                        Err(p::AGAIN) => {
                            u::call(p::YIELD, 0, 0, 0);
                        }
                        _ => return Err(Error::Permission),
                    }
                }
            }
            DRIVER
        };
        let mut m = p::Message::EMPTY;
        unsafe {
            REQUEST += 1;
            m.id = REQUEST;
        }
        m.operation = operation;
        m.argument[0] = sector;
        if operation == p::BLOCK_WRITE {
            m.length = 512;
            m.bytes = *bytes;
        }
        match u::rpc(cap, &m) {
            Ok(reply) if reply.argument[0] as i64 == 0 => {
                if operation == p::BLOCK_READ {
                    if reply.length != 512 {
                        return Err(Error::Corrupt);
                    }
                    *bytes = reply.bytes;
                }
                return Ok(());
            }
            Ok(reply) if reply.argument[0] as i64 == p::READ_ONLY => return Err(Error::ReadOnly),
            Ok(reply)
                if matches!(
                    reply.argument[0] as i64,
                    p::IO_ERROR | p::BAD_HANDLE | p::AGAIN
                ) => {}
            Err(p::BAD_HANDLE | p::IO_ERROR | p::AGAIN) => {}
            _ => return Err(Error::Corrupt),
        }
        unsafe {
            DRIVER = 0;
        }
        u::call(p::YIELD, 0, 0, 0);
    }
    Err(Error::Corrupt)
}
fn read(sector: u64) -> Result<[u8; 512], Error> {
    let mut b = [0; 512];
    block(p::BLOCK_READ, sector, &mut b)?;
    Ok(b)
}
fn write(sector: u64, mut b: [u8; 512]) -> Result<(), Error> {
    block(p::BLOCK_WRITE, sector, &mut b)
}
fn flush() -> Result<(), Error> {
    block(p::BLOCK_FLUSH, 0, &mut [0; 512])
}
fn bank(index: usize) -> u64 {
    if index == 0 {
        64
    } else {
        4096
    }
}
fn save(index: usize, interruptible: bool) -> Result<(), Error> {
    let s = state(index);
    let count = s.encode(wire())?;
    let digest = fs::hash(&wire()[..count]);
    for part in 0..(count + 511) / 512 {
        let start = part * 512;
        let n = (count - start).min(512);
        let mut b = [0; 512];
        b[..n].copy_from_slice(&wire()[start..start + n]);
        write(bank(index) + 1 + part as u64, b)?;
    }
    flush()?;
    if interruptible {
        u::report(0x3c0, s.generation, count as u64);
    }
    let commit = fs::commit_sector(s.generation, count, digest, s.transaction);
    write(bank(index), commit)?;
    flush()?;
    if read(bank(index))? != commit {
        return Err(Error::Corrupt);
    }
    u::report(0x321, s.generation, count as u64);
    Ok(())
}
fn mount(readonly: bool, format: bool) -> Result<(usize, bool), Error> {
    let mut valid = [false; 2];
    let mut blank = [false; 2];
    let mut corrupt = false;
    for i in 0..2 {
        let header = read(bank(i))?;
        blank[i] = header.iter().all(|&b| b == 0);
        if blank[i] {
            continue;
        }
        let Ok((generation, length, digest, transaction)) = fs::inspect_commit(&header) else {
            corrupt = true;
            continue;
        };
        for part in 0..(length + 511) / 512 {
            let bytes = read(bank(i) + 1 + part as u64)?;
            let start = part * 512;
            let n = (length - start).min(512);
            wire()[start..start + n].copy_from_slice(&bytes[..n]);
        }
        if fs::hash(&wire()[..length]) != digest
            || state(i).decode(&wire()[..length]).is_err()
            || state(i).generation != generation
            || state(i).transaction != transaction
        {
            corrupt = true;
            continue;
        }
        valid[i] = true;
    }
    if !valid[0] && !valid[1] {
        if format && !readonly && blank == [true, true] {
            state(0).initialize();
            state(0).generation = 1;
            save(0, false)?;
            return Ok((0, false));
        }
        return Err(Error::Corrupt);
    }
    if valid == [true, true] && state(0).generation == state(1).generation {
        return Err(Error::Corrupt);
    }
    let active = if valid[0] && (!valid[1] || state(0).generation > state(1).generation) {
        0
    } else {
        1
    };
    if corrupt {
        u::report(0x322, state(active).generation, 1);
    }
    Ok((active, readonly || corrupt))
}
fn errno(error: Error) -> i64 {
    match error {
        Error::Invalid => p::INVALID,
        Error::NotFound => p::NOT_FOUND,
        Error::Exists => -17,
        Error::Permission => p::PERMISSION,
        Error::Exhausted => p::EXHAUSTED,
        Error::NotDirectory => -20,
        Error::IsDirectory => -21,
        Error::NotEmpty => -39,
        Error::Stale => p::STALE,
        Error::Expired => -110,
        Error::Corrupt => p::IO_ERROR,
        Error::ReadOnly => p::READ_ONLY,
        Error::Busy => p::AGAIN,
    }
}
fn path(m: &p::Message) -> Result<&str, Error> {
    let length = m.length as usize;
    if length == 0 || length > p::PAYLOAD {
        return Err(Error::Invalid);
    }
    core::str::from_utf8(&m.bytes[..length]).map_err(|_| Error::Invalid)
}
struct Server {
    active: usize,
    writer: u64,
    writer_uid: u32,
    deadline: u64,
    operations: usize,
    readonly: bool,
    handles: Handles,
}
impl Server {
    fn selected(&self, actor: u64) -> usize {
        if actor == self.writer {
            1 - self.active
        } else {
            self.active
        }
    }
    fn writable(&self, e: &p::Envelope) -> Result<usize, Error> {
        if self.readonly {
            return Err(Error::ReadOnly);
        }
        if self.writer != e.sender || e.rights & FS_WRITE == 0 || e.uid != self.writer_uid {
            return Err(Error::Permission);
        }
        Ok(1 - self.active)
    }
    fn operation(&mut self, e: &p::Envelope, out: &mut [u8; 512]) -> Result<(i64, usize), Error> {
        let m = &e.message;
        let now = u::ticks();
        if self.writer != 0 && (now >= self.deadline || u::call(p::INFO, 13, self.writer, 0) == 0) {
            self.writer = 0;
            u::report(0x324, 0, 0);
        }
        if !m.valid() {
            return Err(Error::Invalid);
        }
        if self.writer == e.sender {
            self.operations += 1;
            if self.operations > 128 {
                self.writer = 0;
                return Err(Error::Exhausted);
            }
        }
        match m.operation {
            p::FS_BEGIN => {
                if self.readonly {
                    return Err(Error::ReadOnly);
                }
                if e.rights & FS_WRITE == 0 || m.length != 16 {
                    return Err(Error::Permission);
                }
                if state(self.active).transaction == m.bytes[..16]
                    && state(self.active).transaction_uid == e.uid
                {
                    return Ok((1, 0));
                }
                if self.writer != 0 {
                    return Err(Error::Busy);
                }
                let source = state(self.active) as *const Snapshot;
                unsafe {
                    state(1 - self.active).copy_from(&*source);
                }
                let staged = state(1 - self.active);
                staged.generation = state(self.active)
                    .generation
                    .checked_add(1)
                    .ok_or(Error::Exhausted)?;
                staged.transaction.copy_from_slice(&m.bytes[..16]);
                staged.transaction_uid = e.uid;
                self.writer = e.sender;
                self.writer_uid = e.uid;
                self.deadline = now + 100000;
                self.operations = 0;
                Ok((0, 0))
            }
            p::FS_COMMIT => {
                if self.writer == 0
                    && m.length == 16
                    && state(self.active).transaction == m.bytes[..16]
                    && state(self.active).transaction_uid == e.uid
                {
                    return Ok((state(self.active).generation as i64, 0));
                }
                let index = self.writable(e)?;
                if m.length != 16 || state(index).transaction != m.bytes[..16] {
                    return Err(Error::Invalid);
                }
                save(index, true)?;
                self.active = index;
                self.writer = 0;
                Ok((state(index).generation as i64, 0))
            }
            p::FS_ABORT => {
                self.writable(e)?;
                self.writer = 0;
                Ok((0, 0))
            }
            p::FS_CREATE | p::FS_MKDIR => {
                let index = self.writable(e)?;
                let i = state(index).create(
                    e.uid,
                    path(m)?,
                    if m.operation == p::FS_CREATE {
                        fs::FILE
                    } else {
                        fs::DIRECTORY
                    },
                    u16::try_from(m.argument[0]).map_err(|_| Error::Invalid)?,
                )?;
                Ok((i as i64, 0))
            }
            p::FS_OPEN => {
                let rights = u8::try_from(m.argument[0]).map_err(|_| Error::Invalid)?;
                if rights & fs::WRITE != 0 && (self.readonly || e.rights & FS_WRITE == 0) {
                    return Err(if self.readonly {
                        Error::ReadOnly
                    } else {
                        Error::Permission
                    });
                }
                let ttl = m.argument[1];
                if ttl == 0 || ttl > 100000 {
                    return Err(Error::Invalid);
                }
                let handle = self.handles.open(
                    state(self.selected(e.sender)),
                    e.sender,
                    e.uid,
                    path(m)?,
                    rights,
                    now + ttl,
                )?;
                Ok((handle as i64, 0))
            }
            p::FS_READ => {
                let state = state(self.selected(e.sender));
                let i = self
                    .handles
                    .check(state, e.sender, m.argument[0], fs::READ, now)?;
                let length = usize::try_from(m.argument[2]).map_err(|_| Error::Invalid)?;
                if length > 512 {
                    return Err(Error::Invalid);
                }
                let n = state.read(
                    i,
                    e.uid,
                    usize::try_from(m.argument[1]).map_err(|_| Error::Invalid)?,
                    &mut out[..length],
                )?;
                Ok((n as i64, n))
            }
            p::FS_WRITE => {
                let index = self.writable(e)?;
                let s = state(index);
                let i = self
                    .handles
                    .check(s, e.sender, m.argument[0], fs::WRITE, now)?;
                let n = s.write(
                    i,
                    e.uid,
                    usize::try_from(m.argument[1]).map_err(|_| Error::Invalid)?,
                    &m.bytes[..m.length as usize],
                )?;
                Ok((n as i64, 0))
            }
            p::FS_CLOSE => {
                self.handles.close(e.sender, m.argument[0])?;
                Ok((0, 0))
            }
            p::FS_CHMOD => {
                let index = self.writable(e)?;
                state(index).chmod(
                    e.uid,
                    path(m)?,
                    u16::try_from(m.argument[0]).map_err(|_| Error::Invalid)?,
                )?;
                Ok((0, 0))
            }
            p::FS_REMOVE => {
                let index = self.writable(e)?;
                state(index).remove(e.uid, path(m)?)?;
                Ok((0, 0))
            }
            p::FS_RENAME => {
                let index = self.writable(e)?;
                let bytes = &m.bytes[..m.length as usize];
                let split = bytes.iter().position(|&b| b == 0).ok_or(Error::Invalid)?;
                let old = core::str::from_utf8(&bytes[..split]).map_err(|_| Error::Invalid)?;
                let new = core::str::from_utf8(&bytes[split + 1..]).map_err(|_| Error::Invalid)?;
                state(index).rename(e.uid, old, new)?;
                Ok((0, 0))
            }
            p::FS_TRUNCATE => {
                let index = self.writable(e)?;
                let s = state(index);
                let i = self
                    .handles
                    .check(s, e.sender, m.argument[0], fs::WRITE, now)?;
                s.truncate(
                    i,
                    e.uid,
                    usize::try_from(m.argument[1]).map_err(|_| Error::Invalid)?,
                )?;
                Ok((0, 0))
            }
            p::FS_STAT => {
                let s = state(self.selected(e.sender));
                let i = s.lookup(e.uid, path(m)?)?;
                let n = &s.nodes[i];
                out[..32].fill(0);
                out[..4].copy_from_slice(&n.owner.to_le_bytes());
                out[4..6].copy_from_slice(&n.mode.to_le_bytes());
                out[6] = n.kind;
                out[8..16].copy_from_slice(&(n.length as u64).to_le_bytes());
                out[16..24].copy_from_slice(&(n.generation as u64).to_le_bytes());
                out[24..32].copy_from_slice(&s.generation.to_le_bytes());
                Ok((0, 32))
            }
            p::FS_LIST => {
                let s = state(self.selected(e.sender));
                match s.list(e.uid, path(m)?, m.argument[0] as usize)? {
                    None => Ok((0, 0)),
                    Some((i, n)) => {
                        let len = n.name_length as usize;
                        out[..len].copy_from_slice(&n.name[..len]);
                        Ok(((i + 1) as i64, len))
                    }
                }
            }
            _ => Err(Error::Invalid),
        }
    }
}
#[no_mangle]
pub extern "C" fn _start(_role: u64) -> ! {
    let case = u::info(0);
    let readonly = u::info(10) != 0;
    let (active, readonly) = mount(readonly, matches!(case, 1 | 6 | 7)).unwrap_or_else(|_| {
        u::report(0x32f, case, 0);
        u::exit(2)
    });
    let mut server = Server {
        active,
        writer: 0,
        writer_uid: 0,
        deadline: 0,
        operations: 0,
        readonly,
        handles: Handles::new(u::info(1) as u32),
    };
    u::report(0x320, state(active).generation, readonly as u64);
    loop {
        let envelope = u::receive();
        if envelope.sender == 0 && envelope.message.operation == p::PEER_EXIT {
            let actor = envelope.message.argument[0];
            let count = server.handles.cleanup(actor);
            if server.writer == actor {
                server.writer = 0;
            }
            u::report(0x325, actor, count as u64);
            continue;
        }
        if envelope.sender == 0
            || envelope.rights & phikernel_native_r03::image_manifest::FS_READ == 0
            || envelope.rights & BLOCK != 0
        {
            u::reply(&envelope, p::PERMISSION, &[]);
            continue;
        }
        let mut output = [0; 512];
        match server.operation(&envelope, &mut output) {
            Ok((result, length)) => u::reply(&envelope, result, &output[..length]),
            Err(error) => u::reply(&envelope, errno(error), &[]),
        }
    }
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    u::report(0xfff, 0, 0);
    u::exit(2)
}
