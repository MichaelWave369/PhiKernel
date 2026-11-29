//! Original bounded Ethernet/ARP/IPv4/UDP/ICMP echo codec and process-owned socket table.
//! No driver, model, heap allocation, routing daemon or hosted socket dependency.
use crate::protocol as p;
pub const FRAME: usize = 512;
pub const DATAGRAM: usize = 384;
pub const SOCKETS: usize = 8;
pub const GUEST: u32 = 0xc000_0202;
pub const PEER: u32 = 0xc000_0201;
pub const LOOPBACK: u32 = 0x7f00_0001;
pub const LOCAL_PORT: u16 = 3690;
pub const PEER_PORT: u16 = 3691;
pub const GUEST_MAC: [u8; 6] = [0x52, 0x54, 0, 0x36, 0x90, 1];

fn word(v: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([v[at], v[at + 1]])
}
fn number(v: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(v[at..at + 4].try_into().unwrap())
}
fn put(v: &mut [u8], at: usize, n: u16) {
    v[at..at + 2].copy_from_slice(&n.to_be_bytes());
}
fn sum(mut value: u32, bytes: &[u8]) -> u32 {
    for pair in bytes.chunks(2) {
        value += ((pair[0] as u32) << 8) | pair.get(1).copied().unwrap_or(0) as u32;
    }
    value
}
fn finish(mut value: u32) -> u16 {
    while value > 65535 {
        value = (value & 65535) + (value >> 16);
    }
    !(value as u16)
}
pub fn checksum(bytes: &[u8]) -> u16 {
    finish(sum(0, bytes))
}
fn udp_checksum(source: u32, destination: u32, udp: &[u8]) -> u16 {
    let base = sum(
        sum(17 + udp.len() as u32, &source.to_be_bytes()),
        &destination.to_be_bytes(),
    );
    finish(sum(base, udp))
}

pub fn arp(out: &mut [u8; FRAME], mac: &[u8; 6], peer_mac: Option<&[u8; 6]>, reply: bool) -> usize {
    out.fill(0);
    out[..6].copy_from_slice(peer_mac.unwrap_or(&[255; 6]));
    out[6..12].copy_from_slice(mac);
    put(out, 12, 0x0806);
    put(out, 14, 1);
    put(out, 16, 0x0800);
    out[18] = 6;
    out[19] = 4;
    put(out, 20, if reply { 2 } else { 1 });
    out[22..28].copy_from_slice(mac);
    out[28..32].copy_from_slice(&GUEST.to_be_bytes());
    if let Some(peer) = peer_mac {
        out[32..38].copy_from_slice(peer);
    }
    out[38..42].copy_from_slice(&PEER.to_be_bytes());
    60
}
/// Only the reference peer and local target may update the one-entry ARP cache.
pub fn read_arp(frame: &[u8], mac: &[u8; 6]) -> Result<(bool, [u8; 6]), i64> {
    if !(42..=FRAME).contains(&frame.len())
        || word(frame, 12) != 0x0806
        || word(frame, 14) != 1
        || word(frame, 16) != 0x0800
        || frame[18..20] != [6, 4]
        || !matches!(word(frame, 20), 1 | 2)
    {
        return Err(p::INVALID);
    }
    let sender: [u8; 6] = frame[22..28].try_into().unwrap();
    let reply = word(frame, 20) == 2;
    if frame[6..12] != sender
        || sender == [0; 6]
        || sender[0] & 1 != 0
        || number(frame, 28) != PEER
        || number(frame, 38) != GUEST
        || !(frame[..6] == *mac || !reply && frame[..6] == [255; 6])
        || (reply && frame[32..38] != *mac)
    {
        return Err(p::PERMISSION);
    }
    Ok((reply, sender))
}
pub fn udp(
    out: &mut [u8; FRAME],
    source_mac: &[u8; 6],
    peer_mac: &[u8; 6],
    payload: &[u8],
    sequence: u16,
) -> Result<usize, i64> {
    if payload.is_empty() || payload.len() > DATAGRAM {
        return Err(p::INVALID);
    }
    out.fill(0);
    out[..6].copy_from_slice(peer_mac);
    out[6..12].copy_from_slice(source_mac);
    put(out, 12, 0x0800);
    out[14] = 0x45;
    put(out, 16, (28 + payload.len()) as u16);
    put(out, 18, sequence);
    put(out, 20, 0x4000);
    out[22] = 64;
    out[23] = 17;
    out[26..30].copy_from_slice(&GUEST.to_be_bytes());
    out[30..34].copy_from_slice(&PEER.to_be_bytes());
    let header_checksum = checksum(&out[14..34]);
    put(out, 24, header_checksum);
    put(out, 34, LOCAL_PORT);
    put(out, 36, PEER_PORT);
    put(out, 38, (8 + payload.len()) as u16);
    out[42..42 + payload.len()].copy_from_slice(payload);
    let c = udp_checksum(GUEST, PEER, &out[34..42 + payload.len()]);
    put(out, 40, if c == 0 { 65535 } else { c });
    Ok((42 + payload.len()).max(60))
}
pub fn read_udp<'a>(frame: &'a [u8], mac: &[u8; 6], peer_mac: &[u8; 6]) -> Result<&'a [u8], i64> {
    if !(42..=FRAME).contains(&frame.len())
        || frame[..6] != *mac
        || frame[6..12] != *peer_mac
        || word(frame, 12) != 0x0800
        || frame[14] != 0x45
        || frame[22] == 0
        || frame[23] != 17
    {
        return Err(p::INVALID);
    }
    let size = word(frame, 16) as usize;
    if size < 28
        || size + 14 > frame.len()
        || word(frame, 20) & 0xbfff != 0
        || checksum(&frame[14..34]) != 0
    {
        return Err(p::INVALID);
    }
    if number(frame, 26) != PEER
        || number(frame, 30) != GUEST
        || word(frame, 34) != PEER_PORT
        || word(frame, 36) != LOCAL_PORT
    {
        return Err(p::PERMISSION);
    }
    let length = word(frame, 38) as usize;
    if length != size - 20
        || !(9..=DATAGRAM + 8).contains(&length)
        || word(frame, 40) == 0
        || udp_checksum(PEER, GUEST, &frame[34..14 + size]) != 0
    {
        return Err(p::INVALID);
    }
    Ok(&frame[42..14 + size])
}

/// Bounded IPv4 echo request for the existing static peer. No raw application
/// access, routing, broadcast, fragmentation or arbitrary ICMP type is admitted.
pub const ECHO_ID: u16 = 0x3690;
pub fn echo_request(
    out: &mut [u8; FRAME],
    mac: &[u8; 6],
    peer_mac: &[u8; 6],
    payload: &[u8],
    sequence: u16,
) -> Result<usize, i64> {
    if payload.is_empty() || payload.len() > DATAGRAM {
        return Err(p::INVALID);
    }
    out.fill(0);
    out[..6].copy_from_slice(peer_mac);
    out[6..12].copy_from_slice(mac);
    put(out, 12, 0x0800);
    out[14] = 0x45;
    put(out, 16, (28 + payload.len()) as u16);
    put(out, 18, sequence);
    put(out, 20, 0x4000);
    out[22] = 64;
    out[23] = 1;
    out[26..30].copy_from_slice(&GUEST.to_be_bytes());
    out[30..34].copy_from_slice(&PEER.to_be_bytes());
    let c = checksum(&out[14..34]);
    put(out, 24, c);
    out[34] = 8;
    put(out, 38, ECHO_ID);
    put(out, 40, sequence);
    let end = 42 + payload.len();
    out[42..end].copy_from_slice(payload);
    let c = checksum(&out[34..end]);
    put(out, 36, c);
    Ok(end.max(60))
}
pub fn read_echo_reply<'a>(
    frame: &'a [u8],
    mac: &[u8; 6],
    peer_mac: &[u8; 6],
    sequence: u16,
    challenge: &[u8],
) -> Result<&'a [u8], i64> {
    if !(42..=FRAME).contains(&frame.len())
        || challenge.is_empty()
        || challenge.len() > DATAGRAM
        || frame[..6] != *mac
        || frame[6..12] != *peer_mac
        || word(frame, 12) != 0x0800
        || frame[14] != 0x45
        || frame[22] == 0
        || frame[23] != 1
    {
        return Err(p::INVALID);
    }
    let size = word(frame, 16) as usize;
    if size != 28 + challenge.len()
        || size + 14 > frame.len()
        || word(frame, 20) & 0xbfff != 0
        || checksum(&frame[14..34]) != 0
    {
        return Err(p::INVALID);
    }
    if number(frame, 26) != PEER || number(frame, 30) != GUEST {
        return Err(p::PERMISSION);
    }
    let end = 14 + size;
    if frame[34..36] != [0, 0]
        || word(frame, 38) != ECHO_ID
        || word(frame, 40) != sequence
        || checksum(&frame[34..end]) != 0
        || &frame[42..end] != challenge
    {
        return Err(p::INVALID);
    }
    Ok(&frame[42..end])
}

#[derive(Clone, Copy)]
pub struct Socket {
    pub owner: u64,
    pub generation: u32,
    pub expires: u64,
    pub address: u32,
    pub live: bool,
    pub length: usize,
    pub bytes: [u8; DATAGRAM],
}
impl Socket {
    const EMPTY: Self = Self {
        owner: 0,
        generation: 0,
        expires: 0,
        address: 0,
        live: false,
        length: 0,
        bytes: [0; DATAGRAM],
    };
}
pub struct Table {
    pub slots: [Socket; SOCKETS],
    cookie: u32,
}
impl Table {
    pub fn new(cookie: u32) -> Self {
        let mut slots = [Socket::EMPTY; SOCKETS];
        for s in &mut slots {
            s.generation = 1;
        }
        Self { slots, cookie }
    }
    fn token(&self, index: usize) -> u64 {
        ((self.slots[index].generation as u64) << 38)
            | (((self.cookie & 0x3fff_ffff) as u64) << 8)
            | (index as u64 + 1)
    }
    pub fn open(
        &mut self,
        owner: u64,
        uid: u32,
        address: u64,
        port: u64,
        rights: u64,
        ttl: u64,
        now: u64,
    ) -> Result<u64, i64> {
        if uid != 1001
            || !matches!(address,x if x==PEER as u64 || x==LOOPBACK as u64)
            || port != PEER_PORT as u64
        {
            return Err(p::PERMISSION);
        }
        if owner == 0 || rights != 3 || !(1..=1000).contains(&ttl) {
            return Err(p::INVALID);
        }
        let expires = now.checked_add(ttl).ok_or(p::INVALID)?;
        let index = self
            .slots
            .iter()
            .position(|s| !s.live && s.generation < (1 << 25) - 1)
            .ok_or(p::EXHAUSTED)?;
        let s = &mut self.slots[index];
        s.owner = owner;
        s.address = address as u32;
        s.expires = expires;
        s.live = true;
        Ok(self.token(index))
    }
    pub fn check(&self, owner: u64, handle: u64, now: u64) -> Result<usize, i64> {
        let low = (handle & 255) as usize;
        if low == 0 || low > SOCKETS {
            return Err(p::STALE);
        }
        let index = low - 1;
        let s = &self.slots[index];
        if !s.live || self.token(index) != handle || s.owner != owner {
            return Err(p::STALE);
        }
        if s.expires <= now {
            return Err(p::TIMED_OUT);
        }
        Ok(index)
    }
    pub fn close(&mut self, owner: u64, handle: u64) -> Result<(), i64> {
        let index = self.check(owner, handle, 0)?;
        self.clear(index);
        Ok(())
    }
    fn clear(&mut self, index: usize) {
        let generation = self.slots[index]
            .generation
            .saturating_add(1)
            .min((1 << 25) - 1);
        self.slots[index] = Socket {
            generation,
            ..Socket::EMPTY
        };
    }
    pub fn cleanup(&mut self, owner: u64) -> usize {
        let mut count = 0;
        for index in 0..SOCKETS {
            if self.slots[index].live && self.slots[index].owner == owner {
                self.clear(index);
                count += 1;
            }
        }
        count
    }
}
