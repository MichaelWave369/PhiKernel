#![no_std]
#![no_main]
//! Original isolated network service; Ethernet and IP parsing never enter kernel.
use phikernel_native_r03::{image_manifest as signed, net};
use phikernel_native_services::{self as u, p};
static mut REQUEST: u64 = 0x5000;
fn device(operation: u64, bytes: &[u8]) -> Result<p::Message, i64> {
    for _ in 0..3 {
        let cap = u::lookup(if u::info(25) == 1 { 8 } else { 0 })?;
        let mut m = p::Message::EMPTY;
        unsafe {
            REQUEST += 1;
            m.id = REQUEST;
        }
        m.operation = operation;
        m.length = bytes.len() as u64;
        m.bytes[..bytes.len()].copy_from_slice(bytes);
        match u::rpc(cap, &m) {
            Ok(reply) => {
                let result = reply.argument[0] as i64;
                if result >= 0 {
                    return Ok(reply);
                }
                if !matches!(result, p::IO_ERROR | p::BAD_HANDLE | p::STALE) {
                    return Err(result);
                }
            }
            Err(error) if !matches!(error, p::IO_ERROR | p::BAD_HANDLE | p::STALE) => {
                return Err(error)
            }
            _ => {}
        }
    }
    Err(p::IO_ERROR)
}
struct Network {
    mac: [u8; 6],
    peer: Option<[u8; 6]>,
    drops: u64,
    sequence: u16,
    arp_replies: u64,
}
impl Network {
    fn arp_message(&mut self, frame: &[u8]) -> bool {
        match net::read_arp(frame, &self.mac) {
            Ok((true, peer)) => {
                self.peer = Some(peer);
                u::report(0x421, self.drops, 1);
                true
            }
            Ok((false, peer)) => {
                let mut out = [0; net::FRAME];
                let n = net::arp(&mut out, &self.mac, Some(&peer), true);
                if device(p::NET_FRAME_TX, &out[..n]).is_ok() {
                    self.arp_replies += 1;
                    u::report(0x422, self.arp_replies, 1);
                }
                false
            }
            Err(_) => {
                self.drops += 1;
                false
            }
        }
    }
    fn resolve(&mut self) -> Result<[u8; 6], i64> {
        if let Some(mac) = self.peer {
            return Ok(mac);
        }
        let mut out = [0; net::FRAME];
        let n = net::arp(&mut out, &self.mac, None, false);
        for _ in 0..2 {
            device(p::NET_FRAME_TX, &out[..n])?;
            for _ in 0..16 {
                let response = match device(p::NET_FRAME_RX, &[]) {
                    Ok(r) => r,
                    Err(p::TIMED_OUT) => break,
                    Err(e) => return Err(e),
                };
                let frame = &response.bytes[..response.length as usize];
                if self.arp_message(frame) {
                    return Ok(self.peer.unwrap());
                }
            }
        }
        Err(p::TIMED_OUT)
    }
    fn echo(&mut self, bytes: &[u8], out: &mut [u8; net::DATAGRAM]) -> Result<usize, i64> {
        let peer = self.resolve()?;
        let mut frame = [0; net::FRAME];
        self.sequence = self.sequence.checked_add(1).ok_or(p::EXHAUSTED)?;
        let sequence = self.sequence;
        let n = net::echo_request(&mut frame, &self.mac, &peer, bytes, sequence)?;
        device(p::NET_FRAME_TX, &frame[..n])?;
        let mut rejected = 0;
        for _ in 0..16 {
            let response = device(p::NET_FRAME_RX, &[])?;
            let frame = &response.bytes[..response.length as usize];
            if frame.len() >= 14 && frame[12..14] == [8, 6] {
                self.arp_message(frame);
                continue;
            }
            match net::read_echo_reply(frame, &self.mac, &peer, sequence, bytes) {
                Ok(payload) => {
                    out[..payload.len()].copy_from_slice(payload);
                    u::report(0x427, rejected, sequence as u64);
                    return Ok(payload.len());
                }
                Err(_) => {
                    self.drops += 1;
                    rejected += 1;
                }
            }
        }
        Err(p::TIMED_OUT)
    }
    fn exchange(&mut self, bytes: &[u8], out: &mut [u8; net::DATAGRAM]) -> Result<usize, i64> {
        let peer = self.resolve()?;
        let mut frame = [0; net::FRAME];
        self.sequence = self.sequence.wrapping_add(1);
        let n = net::udp(&mut frame, &self.mac, &peer, bytes, self.sequence)?;
        device(p::NET_FRAME_TX, &frame[..n])?;
        for _ in 0..16 {
            let response = device(p::NET_FRAME_RX, &[])?;
            let frame = &response.bytes[..response.length as usize];
            if frame.len() >= 14 && frame[12..14] == [8, 6] {
                self.arp_message(frame);
                continue;
            }
            match net::read_udp(frame, &self.mac, &peer) {
                Ok(payload) => {
                    out[..payload.len()].copy_from_slice(payload);
                    u::report(0x421, self.drops, 2);
                    return Ok(payload.len());
                }
                Err(_) => self.drops += 1,
            }
        }
        Err(p::TIMED_OUT)
    }
}
#[no_mangle]
pub extern "C" fn _start(_role: u64) -> ! {
    if u::info(25) == 1 {
        u::expect(u::lookup(0) == Err(p::PERMISSION)
            && u::lookup(1) == Err(p::PERMISSION)
            && u::call(p::DEVICE, u64::MAX, 0, 0) == p::BAD_HANDLE, 5102);
    }
    let mut sockets = net::Table::new(u::info(1) as u32);
    let reply = device(p::NET_DEVICE_INFO, &[]).unwrap_or_else(|_| u::exit(2));
    u::expect(
        reply.length == 6 && reply.bytes[..6] == net::GUEST_MAC,
        5100,
    );
    let mut network = Network {
        mac: net::GUEST_MAC,
        peer: None,
        drops: 0,
        sequence: 0,
        arp_replies: 0,
    };
    let old_nic_route = if u::info(28) == 1 { u::lookup(8).unwrap_or_else(|_| u::exit(2)) } else { 0 };
    u::report(0x420, 1, 0);
    loop {
        let e = u::receive();
        let m = e.message;
        if e.sender == 0 && e.reply == 0 && m.operation == p::TEST_NIC_RECOVERED && u::info(28) == 1 {
            let fresh = u::lookup(8).unwrap_or_else(|_| u::exit(2));
            let mut probe = p::Message::EMPTY;
            probe.operation = p::NET_DEVICE_INFO;
            u::expect(old_nic_route != 0 && fresh != old_nic_route
                && u::send(old_nic_route,&probe) == Err(p::BAD_HANDLE), 5103);
            let reply = device(p::NET_DEVICE_INFO,&[]).unwrap_or_else(|_| u::exit(2));
            u::expect(reply.length == 6 && reply.bytes[..6] == net::GUEST_MAC,5104);
            u::report(0x4e5,2,1);
            continue;
        }
        if e.sender == 0 && m.operation == p::PEER_EXIT {
            let owner = m.argument[0];
            let cleaned = sockets.cleanup(owner);
            if owner == 102 {
                u::expect(
                    cleaned >= 1
                        && sockets
                            .slots
                            .iter()
                            .all(|s| !s.live && s.bytes.iter().all(|b| *b == 0)),
                    5101,
                );
                u::report(0x425, owner, cleaned as u64);
                u::report(0x426, owner, (cleaned * net::DATAGRAM) as u64);
            }
            continue;
        }
        if e.uid != 1001 || e.rights & signed::NETWORK == 0 {
            u::report(0x424, e.sender, m.operation);
            u::reply(&e, p::PERMISSION, &[]);
            continue;
        }
        if !m.valid() {
            u::reply(&e, p::INVALID, &[]);
            continue;
        }
        let mut output = [0; net::DATAGRAM];
        let mut length = 0;
        let result = match m.operation {
            p::NET_OPEN if m.length == 0 => sockets
                .open(
                    e.sender,
                    e.uid,
                    m.argument[0],
                    m.argument[1],
                    m.argument[2],
                    m.argument[3],
                    u::ticks(),
                )
                .map(|h| h as i64),
            p::NET_CLOSE if m.length == 0 => sockets.close(e.sender, m.argument[0]).map(|_| 0),
            p::NET_SEND => match sockets.check(e.sender, m.argument[0], u::ticks()) {
                Err(error) => Err(error),
                Ok(index) => {
                    let size = m.length as usize;
                    if size == 0 || size > net::DATAGRAM {
                        Err(p::INVALID)
                    } else if sockets.slots[index].length != 0 {
                        Err(p::AGAIN)
                    } else {
                        if sockets.slots[index].address == net::LOOPBACK {
                            output[..size].copy_from_slice(&m.bytes[..size]);
                            length = size;
                            u::report(0x442, e.sender, size as u64);
                        } else {
                            match network.exchange(&m.bytes[..size], &mut output) {
                                Ok(n) => length = n,
                                Err(error) => {
                                    u::report(0x423, error as u64, network.drops);
                                    u::reply(&e, error, &[]);
                                    continue;
                                }
                            }
                        }
                        sockets.slots[index].bytes[..length].copy_from_slice(&output[..length]);
                        sockets.slots[index].length = length;
                        length = 0;
                        Ok(size as i64)
                    }
                }
            },
            p::NET_ECHO => match sockets.check(e.sender, m.argument[0], u::ticks()) {
                Err(error) => Err(error),
                Ok(index) => {
                    if sockets.slots[index].address != net::PEER {
                        Err(p::PERMISSION)
                    } else if m.length == 0 || m.length as usize > net::DATAGRAM
                        || m.argument[1..] != [0; 3]
                    {
                        Err(p::INVALID)
                    } else {
                        match network.echo(&m.bytes[..m.length as usize], &mut output) {
                            Ok(n) => match sockets.check(e.sender, m.argument[0], u::ticks()) {
                                Ok(_) => {
                                    length = n;
                                    Ok(n as i64)
                                }
                                Err(error) => Err(error),
                            },
                            Err(error) => Err(error),
                        }
                    }
                }
            },
            p::NET_RECV if m.length == 0 => {
                match sockets.check(e.sender, m.argument[0], u::ticks()) {
                    Err(error) => Err(error),
                    Ok(index) => {
                        let s = &mut sockets.slots[index];
                        if s.length == 0 {
                            Err(p::AGAIN)
                        } else {
                            length = s.length;
                            output[..length].copy_from_slice(&s.bytes[..length]);
                            s.bytes.fill(0);
                            s.length = 0;
                            Ok(length as i64)
                        }
                    }
                }
            }
            _ => Err(p::UNSUPPORTED),
        };
        match result {
            Ok(value) => u::reply(&e, value, &output[..length]),
            Err(error) => u::reply(&e, error, &[]),
        }
    }
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    u::report(0xfff, 1, 0);
    u::exit(2)
}
