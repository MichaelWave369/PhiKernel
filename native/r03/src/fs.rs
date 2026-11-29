//! Original bounded filesystem model used by an isolated native service.
//! Persistent owner/mode labels are data. Live credentials and handles arrive
//! from the current kernel policy and are never reconstructed from disk.
use sha2::{Digest, Sha256};
pub const NODES: usize = 32;
pub const FILE_BYTES: usize = 32768;
pub const NAME_BYTES: usize = 48;
pub const PATH_BYTES: usize = 256;
pub const SNAPSHOT_BYTES: usize = 64 + NODES * (80 + FILE_BYTES);
pub const READ: u8 = 1;
pub const WRITE: u8 = 2;
pub const DIRECTORY: u8 = 1;
pub const FILE: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    NotFound,
    Exists,
    Permission,
    Exhausted,
    NotDirectory,
    IsDirectory,
    NotEmpty,
    Stale,
    Expired,
    Corrupt,
    ReadOnly,
    Busy,
}
#[derive(Clone, Copy)]
pub struct Node {
    pub kind: u8,
    pub name_length: u8,
    pub mode: u16,
    pub parent: u16,
    pub generation: u32,
    pub owner: u32,
    pub length: u32,
    pub name: [u8; NAME_BYTES],
    pub data: [u8; FILE_BYTES],
}
impl Node {
    pub const EMPTY: Self = Self {
        kind: 0,
        name_length: 0,
        mode: 0,
        parent: 0,
        generation: 0,
        owner: 0,
        length: 0,
        name: [0; NAME_BYTES],
        data: [0; FILE_BYTES],
    };
}
pub struct Snapshot {
    pub generation: u64,
    pub transaction: [u8; 16],
    pub transaction_uid: u32,
    pub nodes: [Node; NODES],
}
impl Snapshot {
    pub const EMPTY: Self = Self {
        generation: 0,
        transaction: [0; 16],
        transaction_uid: 0,
        nodes: [Node::EMPTY; NODES],
    };
    pub fn initialize(&mut self) {
        self.clear();
        self.nodes[0].kind = DIRECTORY;
        self.nodes[0].mode = 0o777;
        self.nodes[0].generation = 1;
    }
    pub fn clear(&mut self) {
        self.generation = 0;
        self.transaction = [0; 16];
        self.transaction_uid = 0;
        for n in &mut self.nodes {
            n.kind = 0;
            n.name_length = 0;
            n.mode = 0;
            n.parent = 0;
            n.generation = 0;
            n.owner = 0;
            n.length = 0;
            n.name.fill(0);
            n.data.fill(0);
        }
    }
    pub fn copy_from(&mut self, other: &Self) {
        self.generation = other.generation;
        self.transaction = other.transaction;
        self.transaction_uid = other.transaction_uid;
        self.nodes.copy_from_slice(&other.nodes);
    }
    fn access(&self, index: usize, uid: u32, rights: u8) -> Result<(), Error> {
        let n = self.nodes.get(index).ok_or(Error::Invalid)?;
        if n.kind == 0 {
            return Err(Error::NotFound);
        }
        let bits = if n.owner == uid {
            (n.mode >> 6) & 7
        } else {
            n.mode & 7
        };
        if bits & rights as u16 != rights as u16 {
            return Err(Error::Permission);
        }
        Ok(())
    }
    fn components<'a>(path: &'a str) -> Result<impl Iterator<Item = &'a str>, Error> {
        if path.is_empty()
            || path.len() > PATH_BYTES
            || !path.starts_with('/')
            || path.contains('\0')
            || (path.len() > 1 && path.ends_with('/'))
        {
            return Err(Error::Invalid);
        }
        let mut depth = 0;
        for name in path.split('/').skip(1) {
            if path == "/" {
                break;
            }
            depth += 1;
            if depth > 8
                || name.is_empty()
                || name.len() > NAME_BYTES
                || name == "."
                || name == ".."
                || !name.bytes().all(|b| b.is_ascii_graphic() && b != b'/')
            {
                return Err(Error::Invalid);
            }
        }
        Ok(path.split('/').skip(1).filter(|s| !s.is_empty()))
    }
    fn child(&self, parent: usize, name: &str) -> Option<usize> {
        self.nodes.iter().position(|n| {
            n.kind != 0
                && n.parent as usize == parent
                && n.name_length as usize == name.len()
                && n.name[..name.len()] == *name.as_bytes()
        })
    }
    pub fn lookup(&self, uid: u32, path: &str) -> Result<usize, Error> {
        let mut at = 0;
        for name in Self::components(path)? {
            if self.nodes[at].kind != DIRECTORY {
                return Err(Error::NotDirectory);
            }
            self.access(at, uid, 1)?;
            at = self.child(at, name).ok_or(Error::NotFound)?;
        }
        Ok(at)
    }
    fn parent<'a>(&self, uid: u32, path: &'a str) -> Result<(usize, &'a str), Error> {
        let _validated = Self::components(path)?;
        let split = path.rfind('/').ok_or(Error::Invalid)?;
        let name = &path[split + 1..];
        if name.is_empty() {
            return Err(Error::Invalid);
        }
        let parent = self.lookup(uid, if split == 0 { "/" } else { &path[..split] })?;
        if self.nodes[parent].kind != DIRECTORY {
            return Err(Error::NotDirectory);
        }
        self.access(parent, uid, 3)?;
        Ok((parent, name))
    }
    pub fn create(&mut self, uid: u32, path: &str, kind: u8, mode: u16) -> Result<usize, Error> {
        if !matches!(kind, FILE | DIRECTORY) || mode & !0o777 != 0 {
            return Err(Error::Invalid);
        }
        let (parent, name) = self.parent(uid, path)?;
        if self.child(parent, name).is_some() {
            return Err(Error::Exists);
        }
        let index = (1..NODES)
            .find(|&i| self.nodes[i].kind == 0 && self.nodes[i].generation != u32::MAX)
            .ok_or(Error::Exhausted)?;
        let n = &mut self.nodes[index];
        n.generation += 1;
        n.kind = kind;
        n.parent = parent as u16;
        n.owner = uid;
        n.mode = mode;
        n.length = 0;
        n.name.fill(0);
        n.name[..name.len()].copy_from_slice(name.as_bytes());
        n.name_length = name.len() as u8;
        n.data.fill(0);
        Ok(index)
    }
    pub fn open(&self, uid: u32, path: &str, rights: u8) -> Result<usize, Error> {
        if rights == 0 || rights & !(READ | WRITE) != 0 {
            return Err(Error::Invalid);
        }
        let index = self.lookup(uid, path)?;
        if self.nodes[index].kind != FILE {
            return Err(Error::IsDirectory);
        }
        self.access(
            index,
            uid,
            if rights == READ {
                4
            } else if rights == WRITE {
                2
            } else {
                6
            },
        )?;
        Ok(index)
    }
    pub fn read(
        &self,
        index: usize,
        uid: u32,
        offset: usize,
        out: &mut [u8],
    ) -> Result<usize, Error> {
        self.access(index, uid, 4)?;
        let n = &self.nodes[index];
        if n.kind != FILE {
            return Err(Error::IsDirectory);
        }
        if offset > n.length as usize {
            return Err(Error::Invalid);
        }
        let length = out.len().min(n.length as usize - offset);
        out[..length].copy_from_slice(&n.data[offset..offset + length]);
        Ok(length)
    }
    pub fn write(
        &mut self,
        index: usize,
        uid: u32,
        offset: usize,
        data: &[u8],
    ) -> Result<usize, Error> {
        self.access(index, uid, 2)?;
        let end = offset.checked_add(data.len()).ok_or(Error::Invalid)?;
        if end > FILE_BYTES {
            return Err(Error::Exhausted);
        }
        let n = &mut self.nodes[index];
        if n.kind != FILE {
            return Err(Error::IsDirectory);
        }
        if offset > n.length as usize {
            n.data[n.length as usize..offset].fill(0);
        }
        n.data[offset..end].copy_from_slice(data);
        n.length = n.length.max(end as u32);
        Ok(data.len())
    }
    pub fn truncate(&mut self, index: usize, uid: u32, length: usize) -> Result<(), Error> {
        self.access(index, uid, 2)?;
        if length > FILE_BYTES {
            return Err(Error::Exhausted);
        }
        let n = &mut self.nodes[index];
        if n.kind != FILE {
            return Err(Error::IsDirectory);
        }
        if length < n.length as usize {
            n.data[length..n.length as usize].fill(0);
        } else {
            n.data[n.length as usize..length].fill(0);
        }
        n.length = length as u32;
        Ok(())
    }
    pub fn chmod(&mut self, uid: u32, path: &str, mode: u16) -> Result<(), Error> {
        if mode & !0o777 != 0 {
            return Err(Error::Invalid);
        }
        let i = self.lookup(uid, path)?;
        if self.nodes[i].owner != uid {
            return Err(Error::Permission);
        }
        self.nodes[i].mode = mode;
        Ok(())
    }
    pub fn remove(&mut self, uid: u32, path: &str) -> Result<(), Error> {
        let (parent, name) = self.parent(uid, path)?;
        let i = self.child(parent, name).ok_or(Error::NotFound)?;
        if self
            .nodes
            .iter()
            .any(|n| n.kind != 0 && n.parent as usize == i)
        {
            return Err(Error::NotEmpty);
        }
        let n = &mut self.nodes[i];
        n.data.fill(0);
        n.kind = 0;
        n.mode = 0;
        n.owner = 0;
        n.length = 0;
        n.parent = 0;
        n.name_length = 0;
        n.name.fill(0);
        Ok(())
    }
    pub fn rename(&mut self, uid: u32, path: &str, destination: &str) -> Result<(), Error> {
        let (old_parent, old_name) = self.parent(uid, path)?;
        let i = self.child(old_parent, old_name).ok_or(Error::NotFound)?;
        let (parent, name) = self.parent(uid, destination)?;
        if self.child(parent, name).is_some() {
            return Err(Error::Exists);
        }
        let mut at = parent;
        for _ in 0..NODES {
            if at == i {
                return Err(Error::Invalid);
            }
            if at == 0 {
                break;
            }
            at = self.nodes[at].parent as usize;
        }
        let original = (
            self.nodes[i].parent,
            self.nodes[i].name,
            self.nodes[i].name_length,
        );
        let n = &mut self.nodes[i];
        n.parent = parent as u16;
        n.name.fill(0);
        n.name[..name.len()].copy_from_slice(name.as_bytes());
        n.name_length = name.len() as u8;
        if self.validate().is_err() {
            let n = &mut self.nodes[i];
            n.parent = original.0;
            n.name = original.1;
            n.name_length = original.2;
            return Err(Error::Invalid);
        }
        Ok(())
    }
    pub fn list(
        &self,
        uid: u32,
        path: &str,
        cursor: usize,
    ) -> Result<Option<(usize, &Node)>, Error> {
        let at = self.lookup(uid, path)?;
        if self.nodes[at].kind != DIRECTORY {
            return Err(Error::NotDirectory);
        }
        self.access(at, uid, 5)?;
        Ok((cursor.max(1)..NODES)
            .find(|&i| self.nodes[i].kind != 0 && self.nodes[i].parent as usize == at)
            .map(|i| (i, &self.nodes[i])))
    }
    pub fn validate(&self) -> Result<(), Error> {
        if self.nodes[0].kind != DIRECTORY
            || self.nodes[0].parent != 0
            || self.nodes[0].name_length != 0
        {
            return Err(Error::Corrupt);
        }
        for (i, n) in self.nodes.iter().enumerate() {
            if n.kind == 0 {
                if n.name_length != 0
                    || n.mode != 0
                    || n.parent != 0
                    || n.owner != 0
                    || n.length != 0
                    || n.name.iter().any(|&b| b != 0)
                {
                    return Err(Error::Corrupt);
                }
                continue;
            }
            if !matches!(n.kind, FILE | DIRECTORY)
                || n.generation == 0
                || n.mode & !0o777 != 0
                || n.length as usize > FILE_BYTES
                || (n.kind == DIRECTORY && n.length != 0)
                || n.parent as usize >= NODES
                || self.nodes[n.parent as usize].kind != DIRECTORY
            {
                return Err(Error::Corrupt);
            }
            if i == 0 {
                continue;
            }
            if n.name_length == 0 || n.name_length as usize > NAME_BYTES {
                return Err(Error::Corrupt);
            }
            if n.name[n.name_length as usize..].iter().any(|&b| b != 0) {
                return Err(Error::Corrupt);
            }
            let name = core::str::from_utf8(&n.name[..n.name_length as usize])
                .map_err(|_| Error::Corrupt)?;
            if name == "."
                || name == ".."
                || !name.bytes().all(|b| b.is_ascii_graphic() && b != b'/')
            {
                return Err(Error::Corrupt);
            }
            if self.nodes[..i].iter().any(|o| {
                o.kind != 0
                    && o.parent == n.parent
                    && o.name_length == n.name_length
                    && o.name == n.name
            }) {
                return Err(Error::Corrupt);
            }
            let mut at = i;
            let mut depth = 0;
            while at != 0 {
                depth += 1;
                if depth > 8 {
                    return Err(Error::Corrupt);
                }
                at = self.nodes[at].parent as usize;
                if at >= NODES {
                    return Err(Error::Corrupt);
                }
            }
        }
        Ok(())
    }
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Error> {
        self.validate()?;
        if out.len() < 64 {
            return Err(Error::Exhausted);
        }
        out[..64].fill(0);
        out[..8].copy_from_slice(b"PHIFS003");
        out[8..16].copy_from_slice(&self.generation.to_le_bytes());
        out[16..32].copy_from_slice(&self.transaction);
        out[32..36].copy_from_slice(&self.transaction_uid.to_le_bytes());
        let mut at = 64usize;
        for n in &self.nodes {
            let length = if n.kind == FILE { n.length as usize } else { 0 };
            if at
                .checked_add(80 + length)
                .is_none_or(|end| end > out.len())
            {
                return Err(Error::Exhausted);
            }
            let h = &mut out[at..at + 80];
            h.fill(0);
            h[0] = n.kind;
            h[1] = n.name_length;
            h[2..4].copy_from_slice(&n.mode.to_le_bytes());
            h[4..6].copy_from_slice(&n.parent.to_le_bytes());
            h[8..12].copy_from_slice(&n.generation.to_le_bytes());
            h[12..16].copy_from_slice(&n.owner.to_le_bytes());
            h[16..20].copy_from_slice(&(length as u32).to_le_bytes());
            h[24..72].copy_from_slice(&n.name);
            at += 80;
            out[at..at + length].copy_from_slice(&n.data[..length]);
            at += length;
        }
        Ok(at)
    }
    pub fn decode(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if bytes.len() < 64
            || bytes.len() > SNAPSHOT_BYTES
            || bytes[..8] != *b"PHIFS003"
            || bytes[36..64].iter().any(|&b| b != 0)
        {
            return Err(Error::Corrupt);
        }
        self.clear();
        self.generation = u64::from_le_bytes(bytes[8..16].try_into().map_err(|_| Error::Corrupt)?);
        self.transaction.copy_from_slice(&bytes[16..32]);
        self.transaction_uid = u32::from_le_bytes(bytes[32..36].try_into().unwrap());
        let mut at = 64;
        for n in &mut self.nodes {
            let h = bytes.get(at..at + 80).ok_or(Error::Corrupt)?;
            if h[6..8]
                .iter()
                .chain(h[20..24].iter())
                .chain(h[72..80].iter())
                .any(|&b| b != 0)
            {
                return Err(Error::Corrupt);
            }
            n.kind = h[0];
            n.name_length = h[1];
            n.mode = u16::from_le_bytes(h[2..4].try_into().unwrap());
            n.parent = u16::from_le_bytes(h[4..6].try_into().unwrap());
            n.generation = u32::from_le_bytes(h[8..12].try_into().unwrap());
            n.owner = u32::from_le_bytes(h[12..16].try_into().unwrap());
            n.length = u32::from_le_bytes(h[16..20].try_into().unwrap());
            n.name.copy_from_slice(&h[24..72]);
            at += 80;
            let length = n.length as usize;
            if length > FILE_BYTES || (n.kind != FILE && length != 0) {
                return Err(Error::Corrupt);
            }
            n.data[..length].copy_from_slice(bytes.get(at..at + length).ok_or(Error::Corrupt)?);
            at += length;
        }
        if at != bytes.len() {
            return Err(Error::Corrupt);
        }
        self.validate()
    }
}

pub fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
pub fn commit_sector(
    generation: u64,
    length: usize,
    digest: [u8; 32],
    transaction: [u8; 16],
) -> [u8; 512] {
    let mut b = [0; 512];
    b[..8].copy_from_slice(b"PHIFSC03");
    b[8..16].copy_from_slice(&generation.to_le_bytes());
    b[16..24].copy_from_slice(&(length as u64).to_le_bytes());
    b[24..56].copy_from_slice(&digest);
    b[56..72].copy_from_slice(&transaction);
    let h = hash(&b[..480]);
    b[480..].copy_from_slice(&h);
    b
}
pub fn inspect_commit(b: &[u8; 512]) -> Result<(u64, usize, [u8; 32], [u8; 16]), Error> {
    if b[..8] != *b"PHIFSC03" || b[72..480].iter().any(|&v| v != 0) || hash(&b[..480]) != b[480..] {
        return Err(Error::Corrupt);
    }
    let generation = u64::from_le_bytes(b[8..16].try_into().unwrap());
    let length = u64::from_le_bytes(b[16..24].try_into().unwrap());
    if generation == 0 || length < 64 || length > SNAPSHOT_BYTES as u64 {
        return Err(Error::Corrupt);
    }
    Ok((
        generation,
        length as usize,
        b[24..56].try_into().unwrap(),
        b[56..72].try_into().unwrap(),
    ))
}

#[derive(Clone, Copy)]
struct Handle {
    actor: u64,
    uid: u32,
    index: usize,
    inode_generation: u32,
    generation: u32,
    rights: u8,
    expiry: u64,
}
impl Handle {
    const EMPTY: Self = Self {
        actor: 0,
        uid: 0,
        index: 0,
        inode_generation: 0,
        generation: 0,
        rights: 0,
        expiry: 0,
    };
}
pub struct Handles {
    slots: [Handle; 32],
}
impl Handles {
    pub const fn new(seed: u32) -> Self {
        let mut h = [Handle::EMPTY; 32];
        let mut i = 0;
        while i < 32 {
            h[i].generation = seed;
            i += 1;
        }
        Self { slots: h }
    }
    pub fn open(
        &mut self,
        state: &Snapshot,
        actor: u64,
        uid: u32,
        path: &str,
        rights: u8,
        expiry: u64,
    ) -> Result<u64, Error> {
        if actor == 0 {
            return Err(Error::Invalid);
        }
        let index = state.open(uid, path, rights)?;
        let i = self
            .slots
            .iter()
            .position(|h| h.actor == 0 && h.generation != u32::MAX)
            .ok_or(Error::Exhausted)?;
        let generation = self.slots[i].generation + 1;
        self.slots[i] = Handle {
            actor,
            uid,
            index,
            inode_generation: state.nodes[index].generation,
            generation,
            rights,
            expiry,
        };
        Ok((generation as u64) << 8 | i as u64)
    }
    pub fn check(
        &self,
        state: &Snapshot,
        actor: u64,
        token: u64,
        rights: u8,
        now: u64,
    ) -> Result<usize, Error> {
        let i = (token & 255) as usize;
        if i >= 32 || token >> 40 != 0 {
            return Err(Error::Stale);
        }
        let h = &self.slots[i];
        if h.actor == 0
            || h.actor != actor
            || h.generation as u64 != token >> 8
            || state.nodes[h.index].kind != FILE
            || state.nodes[h.index].generation != h.inode_generation
        {
            return Err(Error::Stale);
        }
        if now >= h.expiry {
            return Err(Error::Expired);
        }
        if rights == 0 || h.rights & rights != rights {
            return Err(Error::Permission);
        }
        state.access(
            h.index,
            h.uid,
            if rights == READ {
                4
            } else if rights == WRITE {
                2
            } else {
                6
            },
        )?;
        Ok(h.index)
    }
    pub fn cleanup(&mut self, actor: u64) -> usize {
        let mut n = 0;
        for h in &mut self.slots {
            if h.actor == actor {
                h.actor = 0;
                n += 1;
            }
        }
        n
    }
    pub fn close(&mut self, actor: u64, token: u64) -> Result<(), Error> {
        let i = (token & 255) as usize;
        if i >= 32 || token >> 40 != 0 {
            return Err(Error::Stale);
        }
        let h = &mut self.slots[i];
        if h.actor == 0 || h.actor != actor || h.generation as u64 != token >> 8 {
            return Err(Error::Stale);
        }
        h.actor = 0;
        Ok(())
    }
}
