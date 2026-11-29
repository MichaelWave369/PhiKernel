//! Original fixed binary manifest protocol; Ed25519 primitives are upstream
//! ed25519-dalek. All activation and counter writes remain deterministic policy.
use super::fs::hash;
use ed25519_dalek::{Signature, VerifyingKey};
pub const MANIFEST_BYTES: usize = 192;
pub const USER_IMAGE: u32 = 1;
pub const KERNEL_IMAGE: u32 = 2;
pub const DRIVER_IMAGE: u32 = 3;
pub const MMIO: u64 = 1;
pub const DMA: u64 = 2;
pub const IRQ: u64 = 4;
pub const BLOCK: u64 = 8;
pub const FS_READ: u64 = 16;
pub const FS_WRITE: u64 = 32;
pub const NETWORK: u64 = 64;
pub const DISPLAY: u64 = 128;
pub const INPUT: u64 = 256;
pub const UPDATE: u64 = 512;
pub const BOOT_INSTALL: u64 = 1024;
pub const RAW_NETWORK: u64 = 2048;
pub const RIGHTS: u64 = 4095;
// RFC 8032 test public key. This explicitly selected research profile does not
// claim production key custody, Secure Boot or release qualification.
pub const DEVELOPMENT_ROOT: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Shape,
    Signature,
    Image,
    Key,
    Policy,
    Rollback,
    Replay,
}
#[derive(Clone, Copy, Debug)]
pub struct Manifest {
    pub kind: u32,
    pub epoch: u64,
    pub length: usize,
    pub digest: [u8; 32],
    pub rights: u64,
    pub uid: u32,
    pub identity: [u8; 32],
}
fn u32at(v: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(v[at..at + 4].try_into().unwrap())
}
fn u64at(v: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(v[at..at + 8].try_into().unwrap())
}
pub(crate) fn signature(raw: &[u8], domain: &[u8; 16], key: &[u8; 32]) -> Result<(), Error> {
    if raw.len() != MANIFEST_BYTES {
        return Err(Error::Shape);
    }
    let mut message = [0u8; 144];
    message[..16].copy_from_slice(domain);
    message[16..].copy_from_slice(&raw[..128]);
    let key = VerifyingKey::from_bytes(key).map_err(|_| Error::Key)?;
    let signature = Signature::from_slice(&raw[128..]).map_err(|_| Error::Signature)?;
    key.verify_strict(&message, &signature)
        .map_err(|_| Error::Signature)
}
pub fn authenticate_header(raw: &[u8], key: &[u8; 32]) -> Result<Manifest, Error> {
    if raw.len() != MANIFEST_BYTES
        || raw[..8] != *b"PHIIM003"
        || u32at(raw, 8) != 3
        || raw[76..80].iter().any(|&b| b != 0)
    {
        return Err(Error::Shape);
    }
    let kind = u32at(raw, 12);
    let epoch = u64at(raw, 16);
    let length = u64at(raw, 24);
    let rights = u64at(raw, 64);
    let uid = u32at(raw, 72);
    if !matches!(kind, USER_IMAGE | KERNEL_IMAGE | DRIVER_IMAGE)
        || epoch == 0
        || length == 0
        || length > 8 * 1024 * 1024
        || rights & !RIGHTS != 0
        || (rights & FS_WRITE != 0 && rights & FS_READ == 0)
        || (rights & RAW_NETWORK != 0 && rights & NETWORK == 0)
    {
        return Err(Error::Policy);
    }
    if raw[112..128] != hash(key)[..16] {
        return Err(Error::Key);
    }
    signature(raw, b"PHI-IMAGE-V3\0\0\0\0", key)?;
    let digest = raw[32..64].try_into().unwrap();
    Ok(Manifest {
        kind,
        epoch,
        length: length as usize,
        digest,
        rights,
        uid,
        identity: raw[80..112].try_into().unwrap(),
    })
}
pub fn authenticate(raw: &[u8], image: &[u8], key: &[u8; 32]) -> Result<Manifest, Error> {
    let manifest = authenticate_header(raw, key)?;
    if manifest.length != image.len() || manifest.digest != hash(image) {
        return Err(Error::Image);
    }
    Ok(manifest)
}
pub fn require_floor(manifest: &Manifest, floor: u64) -> Result<(), Error> {
    if manifest.epoch < floor {
        return Err(Error::Rollback);
    }
    Ok(())
}
#[derive(Clone, Copy, Debug)]
pub struct Rollback {
    pub epoch: u64,
    pub digest: [u8; 32],
    pub counter: u64,
    pub readonly: bool,
}
pub fn authorize_rollback(
    raw: &[u8],
    key: &[u8; 32],
    floor: u64,
    counter: u64,
    nonce: &[u8; 16],
) -> Result<Rollback, Error> {
    if raw.len() != MANIFEST_BYTES
        || raw[..8] != *b"PHIRB003"
        || raw[104..128].iter().any(|&b| b != 0)
    {
        return Err(Error::Shape);
    }
    signature(raw, b"PHI-ROLLBACK-V3\0", key)?;
    if u64at(raw, 8) != floor || u64at(raw, 16) != counter || raw[64..80] != *nonce {
        return Err(Error::Replay);
    }
    let epoch = u64at(raw, 24);
    if epoch == 0
        || epoch >= floor
        || u64at(raw, 80) != 1
        || counter.checked_add(1) != Some(u64at(raw, 88))
        || u64at(raw, 96) != 3
    {
        return Err(Error::Policy);
    }
    Ok(Rollback {
        epoch,
        digest: raw[32..64].try_into().unwrap(),
        counter,
        readonly: true,
    })
}

/// Closed driver profiles. The secondary network profile describes a future
/// admission path only; the current kernel cannot activate it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverProfile {
    PrimaryBlock,
    PrimaryNetwork,
    SecondaryNetwork,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DriverResources {
    pub requester: u16,
    pub vector: u16,
    pub dma_owner: u64,
    pub device_id: u16,
    pub rights: u64,
    pub irte: u16,
}
impl DriverProfile {
    pub const fn resources(self) -> DriverResources {
        match self {
            Self::PrimaryBlock => DriverResources {
                requester: crate::dma_domains::REQUESTERS[0], vector: 65,
                dma_owner: 900, device_id: 0x1042,
                rights: MMIO | DMA | IRQ | BLOCK, irte: 0,
            },
            Self::PrimaryNetwork => DriverResources {
                requester: crate::dma_domains::REQUESTERS[0], vector: 65,
                dma_owner: 900, device_id: 0x1041,
                rights: MMIO | DMA | IRQ | NETWORK, irte: 0,
            },
            Self::SecondaryNetwork => DriverResources {
                requester: crate::dma_domains::REQUESTERS[1], vector: 66,
                dma_owner: 901, device_id: 0x1041,
                rights: MMIO | DMA | IRQ | NETWORK, irte: 1,
            },
        }
    }
    pub fn warrant(self) -> [u8; 32] {
        let r = self.resources();
        let mut p = [0; 32];
        p[..8].copy_from_slice(match self {
            Self::PrimaryBlock => b"PHIDRV03",
            Self::PrimaryNetwork => b"PHINET04",
            Self::SecondaryNetwork => b"PHINET05",
        });
        p[8..10].copy_from_slice(&r.requester.to_le_bytes());
        p[10..12].copy_from_slice(&r.vector.to_le_bytes());
        p[12..14].copy_from_slice(&(crate::protocol::DMA_PAGES as u16).to_le_bytes());
        p[14..16].copy_from_slice(&4u16.to_le_bytes());
        p[16..24].copy_from_slice(&crate::protocol::IOVA.to_le_bytes());
        p[24..28].copy_from_slice(&((crate::protocol::DMA_PAGES * 4096) as u32).to_le_bytes());
        p[28..30].copy_from_slice(&3u16.to_le_bytes());
        p[30] = 1;
        p
    }
}
/// Validated profile of an authenticated driver image. Not a hardware grant.
/// Only kernel admission can turn it into MMIO, DMA and IRQ authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DriverWarrant(DriverProfile);
impl DriverWarrant {
    pub fn profile(self) -> DriverProfile { self.0 }
}
/// Authenticate bytes and require an exact role, epoch, UID, rights and resource
/// warrant before the kernel can consider the selected profile for admission.
pub fn authenticate_driver(
    raw: &[u8],
    image: &[u8],
    key: &[u8; 32],
    profile: DriverProfile,
) -> Result<DriverWarrant, Error> {
    let m = authenticate(raw, image, key)?;
    if m.kind != DRIVER_IMAGE || m.uid != 0 || m.epoch != 1
        || m.rights != profile.resources().rights || m.identity != profile.warrant()
    {
        return Err(Error::Policy);
    }
    Ok(DriverWarrant(profile))
}
/// Historical wire identities remain byte-for-byte compatible.
pub fn driver_policy() -> [u8; 32] {
    DriverProfile::PrimaryBlock.warrant()
}
pub fn application_channel() -> [u8; 32] {
    hash(b"PhiKernel R0.3 application channel")
}
pub fn network_driver_policy() -> [u8; 32] {
    DriverProfile::PrimaryNetwork.warrant()
}
