#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]
mod firmware;
#[path = "../../kernel/src/io.rs"]
mod io;
#[path = "../../kernel/src/r03/tpm.rs"]
mod tpm;
use core::{
    fmt::{self, Write},
    sync::atomic::{AtomicUsize, Ordering},
};
use phikernel_native::uefi;
use phikernel_native_r03::{
    boot_contract as boot,
    fs::{self, Snapshot},
    image_manifest as signed,
};
static SEQ: AtomicUsize = AtomicUsize::new(0);
static mut IMAGE: [u8; boot::MAX_KERNEL_IMAGE] = [0; boot::MAX_KERNEL_IMAGE];
#[repr(C, align(4096))]
struct Aligned([u8; fs::SNAPSHOT_BYTES + 512]);
static mut WIRE: Aligned = Aligned([0; fs::SNAPSHOT_BYTES + 512]);
static mut SNAPSHOTS: [Snapshot; 2] = [Snapshot::EMPTY, Snapshot::EMPTY];
const SOURCE: &str = env!("PHI_SOURCE_SHA256");
const COMMIT: &str = env!("PHI_SOURCE_COMMIT");
fn emit(event: &str, fields: fmt::Arguments<'_>) {
    let _ = writeln!(
        io::Serial,
        "PHI_BOOT {{\"schema\":1,\"seq\":{},\"event\":\"{}\"{}}}",
        SEQ.fetch_add(1, Ordering::Relaxed),
        event,
        fields
    );
}
fn fail(code: &str) -> ! {
    emit("rejected", format_args!(",\"code\":\"{}\"", code));
    io::exit(0x11)
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    fail("BOOT_RUST_PANIC")
}
struct Hex([u8; 32]);
impl fmt::Display for Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{:02x}", b)?;
        }
        Ok(())
    }
}
fn buffer() -> &'static mut [u8] {
    unsafe { &mut *core::ptr::addr_of_mut!(IMAGE) }
}
fn snapshot(index: usize) -> &'static mut Snapshot {
    unsafe {
        &mut *core::ptr::addr_of_mut!(SNAPSHOTS)
            .cast::<Snapshot>()
            .add(index)
    }
}
fn read_store(fw: &firmware::Firmware) -> Option<usize> {
    let block = match fw.storage() {
        Ok(p) => p,
        Err(status) => {
            emit(
                "storage_unavailable",
                format_args!(",\"status\":{}", status),
            );
            return None;
        }
    };
    let wire = unsafe { &mut (*core::ptr::addr_of_mut!(WIRE)).0 };
    let mut valid = [false; 2];
    for (index, sector) in [64u64, 4096].into_iter().enumerate() {
        if fw.read_blocks(block, sector, &mut wire[..512]).is_err() {
            continue;
        }
        if wire[..512].iter().all(|&b| b == 0) {
            continue;
        }
        let Ok((generation, length, digest, transaction)) =
            fs::inspect_commit(wire[..512].try_into().unwrap())
        else {
            emit("store_bank_reject", format_args!(",\"bank\":{}", index));
            continue;
        };
        let count = (length + 511) & !511;
        if fw
            .read_blocks(block, sector + 1, &mut wire[..count])
            .is_err()
            || fs::hash(&wire[..length]) != digest
            || snapshot(index).decode(&wire[..length]).is_err()
            || snapshot(index).generation != generation
            || snapshot(index).transaction != transaction
        {
            emit("store_bank_reject", format_args!(",\"bank\":{}", index));
            continue;
        }
        valid[index] = true;
    }
    let selected = match valid {
        [true, true] => {
            if snapshot(0).generation == snapshot(1).generation {
                fail("BOOT_STORE_EQUIVOCATION");
            }
            if snapshot(0).generation > snapshot(1).generation {
                0
            } else {
                1
            }
        }
        [true, false] => 0,
        [false, true] => 1,
        _ => return None,
    };
    emit(
        "store_root",
        format_args!(
            ",\"generation\":{},\"bank\":{}",
            snapshot(selected).generation,
            selected
        ),
    );
    Some(selected)
}
fn file(state: usize, path: &str, out: &mut [u8]) -> Result<usize, ()> {
    let s = snapshot(state);
    let index = s.open(0, path, fs::READ).map_err(|_| ())?;
    let length = s.nodes[index].length as usize;
    if length > out.len() {
        return Err(());
    }
    s.read(index, 0, 0, &mut out[..length]).map_err(|_| ())
}
#[derive(Clone, Copy)]
struct Candidate {
    raw: [u8; 192],
    epoch: u64,
    digest: [u8; 32],
    length: usize,
    source: u8,
}
impl Candidate {
    const EMPTY: Self = Self {
        raw: [0; 192],
        epoch: 0,
        digest: [0; 32],
        length: 0,
        source: 0,
    };
}
fn candidate(raw: [u8; 192], source: u8, recovery: bool) -> Option<Candidate> {
    let m = signed::authenticate_header(&raw, &signed::DEVELOPMENT_ROOT).ok()?;
    if m.kind != signed::KERNEL_IMAGE
        || m.uid != 0
        || m.rights != 0
        || m.length > boot::MAX_KERNEL_IMAGE
        || m.identity
            != if recovery {
                boot::recovery_channel()
            } else {
                boot::kernel_channel()
            }
    {
        return None;
    }
    Some(Candidate {
        raw,
        epoch: m.epoch,
        digest: m.digest,
        length: m.length,
        source,
    })
}
fn read_candidate(
    fw: &firmware::Firmware,
    state: Option<usize>,
    c: &Candidate,
    recovery: bool,
) -> Result<(), ()> {
    if c.source == 0 {
        let name = if recovery {
            "\\EFI\\PHI\\RECOVER.EFI"
        } else {
            "\\EFI\\PHI\\KERNEL.EFI"
        };
        if fw.read_file(name, buffer()).map_err(|_| ())? != c.length {
            return Err(());
        }
    } else {
        let state = state.ok_or(())?;
        let slot = if c.source == 1 { b'a' } else { b'b' };
        let mut path = *b"/boot/a/p00";
        path[6] = slot;
        let mut done = 0;
        for part in 0..(c.length + boot::PART_BYTES - 1) / boot::PART_BYTES {
            path[9] = b'0' + (part / 10) as u8;
            path[10] = b'0' + (part % 10) as u8;
            let count = (c.length - done).min(boot::PART_BYTES);
            let name = core::str::from_utf8(&path).map_err(|_| ())?;
            if file(state, name, &mut buffer()[done..done + count])? != count {
                return Err(());
            }
            done += count;
        }
    }
    boot::verify_kernel(&c.raw, &buffer()[..c.length], recovery).map_err(|_| ())?;
    Ok(())
}
#[no_mangle]
pub extern "efiapi" fn efi_main(image: uefi::Handle, table: *mut uefi::SystemTable) -> usize {
    io::init_serial();
    let text = io::boot_nonce().unwrap_or_else(|| fail("BOOT_NONCE"));
    let mut nonce = [0; 16];
    for n in 0..16 {
        nonce[n] =
            u8::from_str_radix(core::str::from_utf8(&text[n * 2..n * 2 + 2]).unwrap(), 16).unwrap();
    }
    let setting = io::boot_setting(b"opt/phikernel/boot-case").unwrap_or_else(|| fail("BOOT_CASE"));
    let case = setting.as_slice();
    if !matches!(
        case,
        b"provision"
            | b"normal"
            | b"stage"
            | b"stage-cut"
            | b"activate-cut"
            | b"recovery"
            | b"rollback"
            | b"rollback-replay"
            | b"rollback-wrong-nonce"
            | b"rollback-bad-signature"
            | b"rollback-app-domain"
    ) {
        fail("BOOT_UNKNOWN_CASE");
    }
    let recovery = case == b"recovery";
    let rollback = case.starts_with(b"rollback");
    emit(
        "loader_entry",
        format_args!(
            ",\"commit\":\"{}\",\"source_sha256\":\"{}\",\"nonce\":\"{}\",\"recovery\":{}",
            COMMIT,
            SOURCE,
            core::str::from_utf8(&text).unwrap(),
            recovery
        ),
    );
    let fw = unsafe { firmware::Firmware::new(image, table) };
    let mut sig = [0; 192];
    let name = if recovery {
        "\\EFI\\PHI\\RECOVER.SIG"
    } else {
        "\\EFI\\PHI\\KERNEL.SIG"
    };
    if fw.read_file(name, &mut sig).ok() != Some(192) {
        fail("BOOT_BOOTSTRAP_MANIFEST");
    }
    let mut candidates = [Candidate::EMPTY; 3];
    candidates[0] = candidate(sig, 0, recovery).unwrap_or_else(|| fail("BOOT_BOOTSTRAP_SIGNATURE"));
    let state = if recovery { None } else { read_store(&fw) };
    if let Some(index) = state {
        for (slot, path) in [(1, "/boot/a/manifest"), (2, "/boot/b/manifest")] {
            let mut raw = [0; 192];
            if file(index, path, &mut raw).ok() == Some(192) {
                if let Some(c) = candidate(raw, slot, false) {
                    candidates[slot as usize] = c;
                } else {
                    emit("slot_manifest_reject", format_args!(",\"slot\":{}", slot));
                }
            }
        }
    }
    // UEFI still owns the identity mapping and descriptors at this pre-handoff
    // point. Kernel entry later replaces both; this mapping is not retained.
    let mut tpm = tpm::Tpm::mapped(
        0xfed40000,
        case == b"provision",
        boot::KERNEL_FLOOR,
        boot::KERNEL_ROLLBACK_USAGE,
    );
    if rollback {
        let mut ticket = [0; 192];
        if io::boot_file(b"opt/phikernel/kernel-rollback-ticket", &mut ticket) != Some(192) {
            fail("BOOT_ROLLBACK_TICKET_REQUIRED");
        }
        let permission = boot::authorize_kernel_rollback(&ticket, tpm.floor, tpm.usage, &nonce)
            .unwrap_or_else(|error| {
                emit(
                    "rollback_reject",
                    format_args!(
                        ",\"reason\":\"{:?}\",\"floor\":{},\"usage\":{},\"kernel_started\":false",
                        error, tpm.floor, tpm.usage
                    ),
                );
                fail("BOOT_ROLLBACK_REJECTED")
            });
        let c = candidates[0];
        if permission.epoch != c.epoch
            || permission.digest != c.digest
            || read_candidate(&fw, None, &c, false).is_err()
        {
            fail("BOOT_ROLLBACK_TARGET");
        }
        let context = boot::Context {
            magic: *b"PHIBCTX4",
            version: 4,
            epoch: c.epoch,
            floor: tpm.floor,
            flags: 1,
            purpose: boot::AUTHORIZED_ROLLBACK,
            image_digest: c.digest,
            manifest_digest: fs::hash(&c.raw),
            nonce,
        };
        let child = fw.prepare(&buffer()[..c.length], &context);
        tpm.consume()
            .unwrap_or_else(|_| fail("BOOT_ROLLBACK_CONSUME"));
        emit("kernel_authenticated",format_args!(",\"epoch\":{},\"floor\":{},\"bytes\":{},\"image_sha256\":\"{}\",\"manifest_sha256\":\"{}\",\"key_scope\":\"PUBLIC_DEVELOPMENT_TEST_ROOT\"",c.epoch,tpm.floor,c.length,Hex(c.digest),Hex(fs::hash(&c.raw))));
        fw.start(child, &context)
    }
    let mut selected = None;
    for _ in 0..3 {
        let Some(index) = (0..3)
            .filter(|&n| candidates[n].epoch != 0)
            .max_by_key(|&n| candidates[n].epoch)
        else {
            break;
        };
        let c = candidates[index];
        candidates[index].epoch = 0;
        if candidates
            .iter()
            .any(|o| o.epoch == c.epoch && o.digest != c.digest)
        {
            fail("BOOT_IMAGE_EQUIVOCATION");
        }
        if c.epoch < tpm.floor {
            emit(
                "candidate_floor_reject",
                format_args!(",\"epoch\":{},\"floor\":{}", c.epoch, tpm.floor),
            );
            continue;
        }
        if c.epoch > tpm.floor && !recovery && tpm.floor.checked_add(1) != Some(c.epoch) {
            emit(
                "candidate_epoch_gap",
                format_args!(",\"epoch\":{},\"floor\":{}", c.epoch, tpm.floor),
            );
            continue;
        }
        if read_candidate(&fw, state, &c, recovery).is_err() {
            emit(
                "candidate_image_reject",
                format_args!(",\"epoch\":{}", c.epoch),
            );
            continue;
        }
        selected = Some(c);
        break;
    }
    let c = selected.unwrap_or_else(|| fail("BOOT_NO_AUTHORIZED_KERNEL"));
    let context = boot::Context {
        magic: *b"PHIBCTX4",
        version: 4,
        epoch: c.epoch,
        floor: if recovery { tpm.floor } else { c.epoch },
        flags: recovery as u64,
        purpose: if recovery {
            boot::RECOVERY
        } else {
            boot::NORMAL
        },
        image_digest: c.digest,
        manifest_digest: fs::hash(&c.raw),
        nonce,
    };
    let child = fw.prepare(&buffer()[..c.length], &context);
    if !recovery && c.epoch > tpm.floor {
        tpm.advance(c.epoch)
            .unwrap_or_else(|_| fail("BOOT_EPOCH_ADVANCE"));
    }
    emit("kernel_authenticated",format_args!(",\"epoch\":{},\"floor\":{},\"bytes\":{},\"image_sha256\":\"{}\",\"manifest_sha256\":\"{}\",\"key_scope\":\"PUBLIC_DEVELOPMENT_TEST_ROOT\"",c.epoch,tpm.floor,c.length,Hex(c.digest),Hex(fs::hash(&c.raw))));
    if case == b"activate-cut" {
        emit(
            "epoch_advance_cut",
            format_args!(",\"floor\":{},\"kernel_started\":false", tpm.floor),
        );
        io::exit(0x10);
    }
    fw.start(child, &context)
}
