//! Host policy/parser tests only. None of these fixtures is VM execution evidence.
extern crate std;
use super::{elf, fs::*, image_manifest as image};
use ed25519_dalek::{Signer, SigningKey};
use std::{boxed::Box, vec};
const SEED: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];
fn snapshot() -> Box<Snapshot> {
    let mut s = Box::new(Snapshot::EMPTY);
    s.initialize();
    s
}
#[test]
fn filesystem_permissions_sparse_write_rename_and_stale_handles() {
    let mut s = snapshot();
    s.create(1001, "/private", DIRECTORY, 0o700).unwrap();
    let file = s.create(1001, "/private/one", FILE, 0o600).unwrap();
    assert_eq!(s.open(1002, "/private/one", READ), Err(Error::Permission));
    s.write(file, 1001, 5, b"hello\0world\xff").unwrap();
    let mut out = [0; 32];
    assert_eq!(s.read(file, 1001, 0, &mut out).unwrap(), 17);
    assert_eq!(&out[..5], &[0; 5]);
    assert_eq!(s.write(file, 1001, FILE_BYTES, b"x"), Err(Error::Exhausted));
    let mut handles = Handles::new(11);
    let h = handles
        .open(&s, 1, 1001, "/private/one", READ | WRITE, 8)
        .unwrap();
    assert_eq!(handles.check(&s, 2, h, READ, 0), Err(Error::Stale));
    assert_eq!(handles.check(&s, 1, h, READ, 8), Err(Error::Expired));
    s.chmod(1001, "/private/one", 0).unwrap();
    assert_eq!(handles.check(&s, 1, h, READ, 0), Err(Error::Permission));
    s.chmod(1001, "/private/one", 0o600).unwrap();
    s.rename(1001, "/private/one", "/private/two").unwrap();
    assert_eq!(handles.check(&s, 1, h, WRITE, 0), Ok(file));
    assert_eq!(
        s.rename(1001, "/private", "/private/loop"),
        Err(Error::Invalid)
    );
    assert_eq!(s.remove(1001, "/private"), Err(Error::NotEmpty));
    s.remove(1001, "/private/two").unwrap();
    assert_eq!(handles.check(&s, 1, h, READ, 0), Err(Error::Stale));
    let next = s.create(1001, "/private/new", FILE, 0o600).unwrap();
    assert_eq!(next, file);
    assert_eq!(handles.check(&s, 1, h, READ, 0), Err(Error::Stale));
    assert_eq!(handles.cleanup(1), 1);
    assert!(handles.open(&s, 1, 1001, "/private/new", READ, 8).is_ok());
    let rebooted = Handles::new(12);
    assert_eq!(rebooted.check(&s, 1, h, READ, 0), Err(Error::Stale));
}
#[test]
fn filesystem_snapshot_roundtrip_validates_untrusted_metadata() {
    let mut s = snapshot();
    s.generation = 9;
    s.transaction = [3; 16];
    s.create(17, "/docs", DIRECTORY, 0o755).unwrap();
    let file = s.create(17, "/docs/data", FILE, 0o644).unwrap();
    s.write(file, 17, 0, &[0, 255, 42, 0, 87]).unwrap();
    let mut bytes = vec![0; SNAPSHOT_BYTES];
    let length = s.encode(&mut bytes).unwrap();
    bytes.truncate(length);
    let mut recovered = snapshot();
    recovered.decode(&bytes).unwrap();
    assert_eq!(recovered.nodes[file].data[..5], [0, 255, 42, 0, 87]);
    assert_eq!(recovered.generation, 9);
    assert_eq!(recovered.transaction, [3; 16]);
    let header = commit_sector(9, length, hash(&bytes), [3; 16]);
    let (gen, size, digest, transaction) = inspect_commit(&header).unwrap();
    assert_eq!(
        (gen, size, digest, transaction),
        (9, length, hash(&bytes), [3; 16])
    );
    let mut bad = header;
    bad[30] ^= 1;
    assert_eq!(inspect_commit(&bad), Err(Error::Corrupt));
    let mut bad = bytes.clone();
    bad[36] = 1;
    assert_eq!(recovered.decode(&bad), Err(Error::Corrupt));
    assert_eq!(recovered.decode(&bytes[..length - 1]), Err(Error::Corrupt));
    let mut bad = bytes.clone();
    bad[64 + 80 + 4..64 + 80 + 6].copy_from_slice(&1u16.to_le_bytes());
    assert_eq!(recovered.decode(&bad), Err(Error::Corrupt));
    assert!(s.lookup(17, "/docs/../data").is_err());
    assert!(s.create(17, "/docs//bad", FILE, 0o600).is_err());
}
fn seal(mut raw: [u8; 192], domain: &[u8; 16]) -> [u8; 192] {
    let key = SigningKey::from_bytes(&SEED);
    let mut data = [0; 144];
    data[..16].copy_from_slice(domain);
    data[16..].copy_from_slice(&raw[..128]);
    raw[128..].copy_from_slice(&key.sign(&data).to_bytes());
    raw
}
fn manifest(payload: &[u8], epoch: u64) -> [u8; 192] {
    let mut raw = [0; 192];
    raw[..8].copy_from_slice(b"PHIIM003");
    raw[8..12].copy_from_slice(&3u32.to_le_bytes());
    raw[12..16].copy_from_slice(&1u32.to_le_bytes());
    raw[16..24].copy_from_slice(&epoch.to_le_bytes());
    raw[24..32].copy_from_slice(&(payload.len() as u64).to_le_bytes());
    raw[32..64].copy_from_slice(&hash(payload));
    raw[64..72].copy_from_slice(&image::FS_READ.to_le_bytes());
    raw[72..76].copy_from_slice(&1001u32.to_le_bytes());
    raw[112..128].copy_from_slice(&hash(&image::DEVELOPMENT_ROOT)[..16]);
    seal(raw, b"PHI-IMAGE-V3\0\0\0\0")
}
#[test]
fn signed_images_reject_modification_wrong_key_and_security_downgrade() {
    let payload = b"original image bytes";
    let good = manifest(payload, 2);
    let trusted = image::authenticate(&good, payload, &image::DEVELOPMENT_ROOT).unwrap();
    assert_eq!(image::require_floor(&trusted, 2), Ok(()));
    assert_eq!(
        image::require_floor(&trusted, 3),
        Err(image::Error::Rollback)
    );
    let mut bad = good;
    bad[191] ^= 1;
    assert!(matches!(
        image::authenticate(&bad, payload, &image::DEVELOPMENT_ROOT),
        Err(image::Error::Signature)
    ));
    assert!(matches!(
        image::authenticate(&good, b"modified", &image::DEVELOPMENT_ROOT),
        Err(image::Error::Image)
    ));
    assert!(image::authenticate(&good, payload, &[0; 32]).is_err());
    let mut bad = good;
    bad[64..72].copy_from_slice(&image::FS_WRITE.to_le_bytes());
    bad = seal(bad, b"PHI-IMAGE-V3\0\0\0\0");
    assert!(matches!(
        image::authenticate(&bad, payload, &image::DEVELOPMENT_ROOT),
        Err(image::Error::Policy)
    ));
}
#[test]
fn rollback_tickets_are_bound_to_counter_nonce_target_and_recovery_scope() {
    let mut raw = [0; 192];
    raw[..8].copy_from_slice(b"PHIRB003");
    for (at, v) in [(8, 2u64), (16, 7), (24, 1), (80, 1), (88, 8), (96, 3)] {
        raw[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }
    raw[32..64].copy_from_slice(&hash(b"older image"));
    raw[64..80].copy_from_slice(&[9; 16]);
    raw = seal(raw, b"PHI-ROLLBACK-V3\0");
    let decision =
        image::authorize_rollback(&raw, &image::DEVELOPMENT_ROOT, 2, 7, &[9; 16]).unwrap();
    assert!(decision.readonly);
    assert_eq!(decision.epoch, 1);
    assert_eq!(decision.digest, hash(b"older image"));
    for (floor, counter, nonce) in [(3, 7, [9; 16]), (2, 8, [9; 16]), (2, 7, [8; 16])] {
        assert!(matches!(
            image::authorize_rollback(&raw, &image::DEVELOPMENT_ROOT, floor, counter, &nonce),
            Err(image::Error::Replay)
        ));
    }
    let mut bad = raw;
    bad[80..88].copy_from_slice(&0u64.to_le_bytes());
    bad = seal(bad, b"PHI-ROLLBACK-V3\0");
    assert!(matches!(
        image::authorize_rollback(&bad, &image::DEVELOPMENT_ROOT, 2, 7, &[9; 16]),
        Err(image::Error::Policy)
    ));
}
#[test]
fn static_elf_rejects_writable_executable_overlap_and_noncode_entry() {
    let mut bytes = vec![0; 8193];
    bytes[..7].copy_from_slice(&[127, b'E', b'L', b'F', 2, 1, 1]);
    bytes[16..18].copy_from_slice(&2u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62u16.to_le_bytes());
    bytes[20..24].copy_from_slice(&1u32.to_le_bytes());
    bytes[24..32].copy_from_slice(&(elf::BASE + 4096).to_le_bytes());
    bytes[32..40].copy_from_slice(&64u64.to_le_bytes());
    bytes[52..54].copy_from_slice(&64u16.to_le_bytes());
    bytes[54..56].copy_from_slice(&56u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&2u16.to_le_bytes());
    for (n, offset, address, flags) in [
        (0, 4096u64, elf::BASE + 4096, 5u32),
        (1, 8192, elf::BASE + 12288, 6),
    ] {
        let a = 64 + n * 56;
        bytes[a..a + 4].copy_from_slice(&1u32.to_le_bytes());
        bytes[a + 4..a + 8].copy_from_slice(&flags.to_le_bytes());
        bytes[a + 8..a + 16].copy_from_slice(&offset.to_le_bytes());
        bytes[a + 16..a + 24].copy_from_slice(&address.to_le_bytes());
        bytes[a + 32..a + 40].copy_from_slice(&1u64.to_le_bytes());
        bytes[a + 40..a + 48].copy_from_slice(&4096u64.to_le_bytes());
        bytes[a + 48..a + 56].copy_from_slice(&4096u64.to_le_bytes());
    }
    assert_eq!(elf::inspect(&bytes).unwrap().count, 2);
    let mut bad = bytes.clone();
    bad[68..72].copy_from_slice(&7u32.to_le_bytes());
    assert!(matches!(elf::inspect(&bad), Err(elf::Error::Permission)));
    let mut bad = bytes.clone();
    bad[136..144].copy_from_slice(&(elf::BASE + 4096).to_le_bytes());
    assert!(matches!(elf::inspect(&bad), Err(elf::Error::Overlap)));
    let mut bad = bytes.clone();
    bad[24..32].copy_from_slice(&(elf::BASE + 12288).to_le_bytes());
    assert!(matches!(elf::inspect(&bad), Err(elf::Error::Entry)));
}

fn pe() -> std::vec::Vec<u8> {
    let mut v = vec![0; 1024];
    v[..2].copy_from_slice(b"MZ");
    v[60..64].copy_from_slice(&128u32.to_le_bytes());
    v[128..132].copy_from_slice(b"PE\0\0");
    for (at, value) in [
        (132, 0x8664u16),
        (134, 1),
        (148, 240),
        (152, 0x20b),
        (220, 10),
    ] {
        v[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    for (at, value) in [
        (168, 4096u32),
        (184, 4096),
        (188, 512),
        (208, 8192),
        (212, 512),
        (400, 1),
        (404, 4096),
        (408, 512),
        (412, 512),
        (428, 0x60000020),
    ] {
        v[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }
    v
}

#[test]
fn kernel_pe_gate_rejects_bad_bounds_imports_wx_and_noncode_entry() {
    use super::boot_contract as boot;
    let good = pe();
    assert_eq!(boot::validate_pe(&good), Ok(()));
    for (at, value) in [
        (60, u32::MAX),
        (168, 8191),
        (184, 2048),
        (208, u32::MAX),
        (272, 1),
        (400, u32::MAX),
        (404, 512),
        (412, 1024),
        (428, 0xe0000020),
    ] {
        let mut bad = good.clone();
        bad[at..at + 4].copy_from_slice(&value.to_le_bytes());
        assert!(
            boot::validate_pe(&bad).is_err(),
            "accepted malformed PE at {}",
            at
        );
    }
    assert!(boot::validate_pe(&good[..500]).is_err());
    let mut bad = good.clone();
    bad[220..222].copy_from_slice(&3u16.to_le_bytes());
    assert!(boot::validate_pe(&bad).is_err());
}

#[test]
fn kernel_and_recovery_channels_cannot_exchange_signed_authority() {
    use super::boot_contract as boot;
    let payload = pe();
    let mut raw = manifest(&payload, 2);
    raw[12..16].copy_from_slice(&image::KERNEL_IMAGE.to_le_bytes());
    raw[64..76].fill(0);
    raw[80..112].copy_from_slice(&boot::kernel_channel());
    raw = seal(raw, b"PHI-IMAGE-V3\0\0\0\0");
    assert!(boot::verify_kernel(&raw, &payload, false).is_ok());
    assert!(matches!(
        boot::verify_kernel(&raw, &payload, true),
        Err(image::Error::Policy)
    ));
    raw[80..112].copy_from_slice(&boot::recovery_channel());
    raw = seal(raw, b"PHI-IMAGE-V3\0\0\0\0");
    assert!(boot::verify_kernel(&raw, &payload, true).is_ok());
    assert!(boot::verify_kernel(&raw, &payload, false).is_err());
    let mut bad = payload.clone();
    bad[1000] ^= 1;
    assert!(boot::verify_kernel(&raw, &bad, true).is_err());
}

#[test]
fn copied_boot_context_enforces_epoch_challenge_and_readonly_purpose() {
    use super::boot_contract::{Context, AUTHORIZED_ROLLBACK, NORMAL, RECOVERY};
    let mut c = Context {
        magic: *b"PHIBCTX4",
        version: 4,
        epoch: 2,
        floor: 2,
        flags: 0,
        purpose: NORMAL,
        image_digest: [1; 32],
        manifest_digest: [2; 32],
        nonce: [3; 16],
    };
    assert_eq!(c.validate(2, &[3; 16], false), Ok(()));
    assert!(c.validate(1, &[3; 16], false).is_err());
    assert!(c.validate(2, &[4; 16], false).is_err());
    assert!(c.validate(2, &[3; 16], true).is_err());
    c.purpose = RECOVERY;
    c.flags = 1;
    assert_eq!(c.validate(2, &[3; 16], true), Ok(()));
    c.floor = 3;
    assert!(c.validate(2, &[3; 16], true).is_err());
    c.purpose = AUTHORIZED_ROLLBACK;
    assert_eq!(c.validate(2, &[3; 16], false), Ok(()));
    c.flags = 0;
    assert!(c.validate(2, &[3; 16], false).is_err());
    c.flags = 3;
    assert!(c.validate(2, &[3; 16], false).is_err());
}

#[test]
fn kernel_rollback_has_separate_domain_and_counter_without_floor_reduction() {
    use super::boot_contract as boot;
    let mut raw = [0; 192];
    raw[..8].copy_from_slice(b"PHIKRB04");
    for (at, value) in [(8, 2u64), (16, 7), (24, 1), (80, 1), (88, 8), (96, 4)] {
        raw[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    raw[32..64].copy_from_slice(&hash(b"older signed kernel"));
    raw[64..80].copy_from_slice(&[9; 16]);
    raw = seal(raw, b"PHI-KERN-RB-V4\0\0");
    let permission = boot::authorize_kernel_rollback(&raw, 2, 7, &[9; 16]).unwrap();
    assert!(permission.readonly);
    assert_eq!(permission.epoch, 1);
    assert_eq!(permission.counter, 7);
    for (floor, usage, nonce) in [(3, 7, [9; 16]), (2, 8, [9; 16]), (2, 7, [8; 16])] {
        assert!(boot::authorize_kernel_rollback(&raw, floor, usage, &nonce).is_err());
    }
    assert!(image::authorize_rollback(&raw, &image::DEVELOPMENT_ROOT, 2, 7, &[9; 16]).is_err());
    let mut bad = raw;
    bad[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
    bad[88..96].fill(0);
    bad = seal(bad, b"PHI-KERN-RB-V4\0\0");
    assert!(boot::authorize_kernel_rollback(&bad, 2, u64::MAX, &[9; 16]).is_err());
    let mut bad = raw;
    bad[80..88].fill(0);
    bad = seal(bad, b"PHI-KERN-RB-V4\0\0");
    assert!(boot::authorize_kernel_rollback(&bad, 2, 7, &[9; 16]).is_err());
}

#[test]
fn network_checksums_cover_odd_lengths_and_fixed_independent_vector() {
    use super::net;
    assert_eq!(
        net::checksum(&[0, 1, 0xf2, 3, 0xf4, 0xf5, 0xf6, 0xf7]),
        0x220d
    );
    assert_eq!(net::checksum(&[1, 2, 3]), 0xfbfd);
    let peer = [2, 0, 0, 0, 0, 1];
    let mut frame = [0; net::FRAME];
    let n = net::udp(&mut frame, &net::GUEST_MAC, &peer, b"odd payload", 7).unwrap();
    frame[..6].copy_from_slice(&net::GUEST_MAC);
    frame[6..12].copy_from_slice(&peer);
    frame[26..30].copy_from_slice(&net::PEER.to_be_bytes());
    frame[30..34].copy_from_slice(&net::GUEST.to_be_bytes());
    frame[34..36].copy_from_slice(&net::PEER_PORT.to_be_bytes());
    frame[36..38].copy_from_slice(&net::LOCAL_PORT.to_be_bytes());
    assert_eq!(
        net::read_udp(&frame[..n], &net::GUEST_MAC, &peer).unwrap(),
        b"odd payload"
    );
    let mut bad = frame;
    bad[42] ^= 1;
    assert!(net::read_udp(&bad[..n], &net::GUEST_MAC, &peer).is_err());
    for at in [14, 16, 20, 24, 30, 36, 38, 40] {
        let mut bad = frame;
        bad[at] ^= 1;
        assert!(net::read_udp(&bad[..n], &net::GUEST_MAC, &peer).is_err());
    }
    for n in 0..42 {
        assert!(net::read_udp(&frame[..n], &net::GUEST_MAC, &peer).is_err());
    }
}

#[test]
fn network_arp_cache_requires_the_expected_local_and_peer_tuple() {
    use super::net;
    let peer = [2, 0, 0, 0, 0, 1];
    let mut frame = [0; net::FRAME];
    let n = net::arp(&mut frame, &net::GUEST_MAC, Some(&peer), true);
    frame[..6].copy_from_slice(&net::GUEST_MAC);
    frame[6..12].copy_from_slice(&peer);
    frame[22..28].copy_from_slice(&peer);
    frame[28..32].copy_from_slice(&net::PEER.to_be_bytes());
    frame[32..38].copy_from_slice(&net::GUEST_MAC);
    frame[38..42].copy_from_slice(&net::GUEST.to_be_bytes());
    assert_eq!(
        net::read_arp(&frame[..n], &net::GUEST_MAC),
        Ok((true, peer))
    );
    for at in [0, 6, 16, 18, 20, 22, 28, 32, 38] {
        let mut bad = frame;
        bad[at] ^= 1;
        assert!(net::read_arp(&bad[..n], &net::GUEST_MAC).is_err());
    }
}

#[test]
fn network_socket_bounds_lifetime_ownership_reuse_and_cleanup_are_enforced() {
    use super::{net, protocol as p};
    let mut table = net::Table::new(u32::MAX);
    let mut handles = [0; 8];
    for h in &mut handles {
        *h = table
            .open(102, 1001, net::PEER as u64, net::PEER_PORT as u64, 3, 10, 5)
            .unwrap();
        assert!(*h < i64::MAX as u64);
    }
    assert_eq!(
        table.open(102, 1001, net::PEER as u64, net::PEER_PORT as u64, 3, 10, 5),
        Err(p::EXHAUSTED)
    );
    assert_eq!(table.check(103, handles[0], 5), Err(p::STALE));
    assert_eq!(table.check(102, handles[0], 15), Err(p::TIMED_OUT));
    table.slots[0].bytes[0] = 99;
    table.close(102, handles[0]).unwrap();
    let h = table
        .open(
            102,
            1001,
            net::LOOPBACK as u64,
            net::PEER_PORT as u64,
            3,
            10,
            5,
        )
        .unwrap();
    assert_ne!(h, handles[0]);
    assert_eq!(table.check(102, handles[0], 5), Err(p::STALE));
    assert_eq!(table.cleanup(102), 8);
    assert!(table
        .slots
        .iter()
        .all(|s| !s.live && s.bytes.iter().all(|b| *b == 0)));
    for (uid, address, port, rights, ttl) in [
        (1002, net::PEER, net::PEER_PORT, 3, 10),
        (1001, 0xcb007101, net::PEER_PORT, 3, 10),
        (1001, net::PEER, 53, 3, 10),
        (1001, net::PEER, net::PEER_PORT, 4, 10),
        (1001, net::PEER, net::PEER_PORT, 3, 1001),
    ] {
        assert!(table
            .open(102, uid, address as u64, port as u64, rights, ttl, 5)
            .is_err());
    }
}

#[test]
fn network_echo_requires_exact_peer_sequence_checksum_and_challenge() {
    use super::net;
    let peer = [2, 0, 0, 0, 0, 1];
    let data = b"odd echo!";
    let mut frame = [0; net::FRAME];
    let n = net::echo_request(&mut frame, &net::GUEST_MAC, &peer, data, 2).unwrap();
    assert_eq!(frame[34], 8);
    assert_eq!(net::checksum(&frame[14..34]), 0);
    assert_eq!(net::checksum(&frame[34..42 + data.len()]), 0);
    frame[..6].copy_from_slice(&net::GUEST_MAC);
    frame[6..12].copy_from_slice(&peer);
    frame[26..30].copy_from_slice(&net::PEER.to_be_bytes());
    frame[30..34].copy_from_slice(&net::GUEST.to_be_bytes());
    frame[34] = 0;
    frame[36..38].fill(0);
    let c = net::checksum(&frame[34..42 + data.len()]);
    frame[36..38].copy_from_slice(&c.to_be_bytes());
    assert_eq!(net::read_echo_reply(&frame[..n], &net::GUEST_MAC, &peer, 2, data), Ok(&data[..]));
    assert!(net::read_echo_reply(&frame[..n], &net::GUEST_MAC, &peer, 3, data).is_err());
    assert!(net::read_echo_reply(&frame[..n], &net::GUEST_MAC, &peer, 2, b"bad echo!").is_err());
    for at in [0, 6, 14, 16, 20, 22, 23, 24, 26, 30, 34, 35, 36, 38, 40, 42] {
        let mut bad = frame;
        bad[at] ^= 1;
        assert!(net::read_echo_reply(&bad[..n], &net::GUEST_MAC, &peer, 2, data).is_err());
    }
    for size in 0..42 + data.len() {
        assert!(net::read_echo_reply(&frame[..size], &net::GUEST_MAC, &peer, 2, data).is_err());
    }
    assert!(net::echo_request(&mut frame, &net::GUEST_MAC, &peer, &[], 2).is_err());
    assert!(net::echo_request(&mut frame, &net::GUEST_MAC, &peer, &[0; net::DATAGRAM + 1], 2).is_err());
}

#[test]
fn signed_device_warrants_are_profile_bound_and_preserve_legacy_bytes() {
    use image::DriverProfile::*;
    let payload = b"driver fixture only";
    let sign = |profile: image::DriverProfile| {
        let mut raw = manifest(payload, 1);
        raw[12..16].copy_from_slice(&image::DRIVER_IMAGE.to_le_bytes());
        raw[64..72].copy_from_slice(&profile.resources().rights.to_le_bytes());
        raw[72..76].fill(0);
        raw[80..112].copy_from_slice(&profile.warrant());
        seal(raw, b"PHI-IMAGE-V3\0\0\0\0")
    };
    let mut golden = [0; 32];
    golden[..8].copy_from_slice(b"PHIDRV03");
    golden[8..].copy_from_slice(&[
        40,0,65,0,32,0,4,0,0,0,0,16,0,0,0,0,0,0,2,0,3,0,1,0,
    ]);
    assert_eq!(PrimaryBlock.warrant(), golden);
    golden[..8].copy_from_slice(b"PHINET04");
    assert_eq!(PrimaryNetwork.warrant(), golden);
    golden[..8].copy_from_slice(b"PHINET05");
    golden[8] = 48;
    golden[10] = 66;
    assert_eq!(SecondaryNetwork.warrant(), golden);
    assert_ne!(PrimaryBlock.resources().dma_owner, SecondaryNetwork.resources().dma_owner);
    assert_ne!(PrimaryBlock.resources().irte, SecondaryNetwork.resources().irte);
    for profile in [PrimaryBlock, PrimaryNetwork, SecondaryNetwork] {
        let raw = sign(profile);
        for target in [PrimaryBlock, PrimaryNetwork, SecondaryNetwork] {
            let actual = image::authenticate_driver(&raw, payload, &image::DEVELOPMENT_ROOT, target);
            if profile == target {
                assert_eq!(actual.unwrap().profile(), target);
            } else {
                assert_eq!(actual, Err(image::Error::Policy));
            }
        }
        for offset in [12, 16, 64, 72, 80, 88, 90, 92, 94, 96, 104, 108, 110, 111] {
            let mut bad = raw;
            bad[offset] ^= 1;
            let bad = seal(bad, b"PHI-IMAGE-V3\0\0\0\0");
            assert!(image::authenticate_driver(&bad, payload, &image::DEVELOPMENT_ROOT, profile).is_err());
        }
        let mut bad = raw;
        bad[191] ^= 1;
        assert!(image::authenticate_driver(&bad, payload, &image::DEVELOPMENT_ROOT, profile).is_err());
        assert!(image::authenticate_driver(&raw, b"altered", &image::DEVELOPMENT_ROOT, profile).is_err());
    }
}
