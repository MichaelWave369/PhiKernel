//! Deterministic native service IPC and revocable device lifecycle.
use super::{
    device::{Device, Iommu, BDF},
    memory::{Memory, Space},
};
use crate::{emit, fail, io, r02::arch};
use core::fmt;
use phikernel_native::mechanisms::{Scheduler, State};
use phikernel_native_r03::{driver_lifecycle, fs::hash, image_manifest as signed, irq_routes, protocol as p};
const COUNT: usize = if matches!(crate::MODE.as_bytes(), b"r03-dual-discovery" | b"r03-dual-grant" | b"r03-dual-execute" | b"r03-dual-exchange" | b"r03-dual-service" | b"r03-dual-nic-retire" | b"r03-dual-nic-dma-retire" | b"r03-dual-nic-restart" | b"r03-dual-nic-dma-restart") { 10 } else { 8 };
static mut UPDATE_IMAGE: [u8; 65536] = [0; 65536];
const DRIVER: &[u8] = include_bytes!(env!("PHI3_DRIVER"));
#[cfg(phikernel_secondary_stage)]
const SECONDARY_DRIVER: &[u8] = include_bytes!(env!("PHI3_SECONDARYDRIVER"));
#[cfg(phikernel_secondary_stage)]
const SECONDARY_MANIFEST: &[u8] = include_bytes!(env!("PHI3_SECONDARYDRIVER_MANIFEST"));
#[cfg(phikernel_dual_service)]
const SECONDARY_SERVICE: &[u8] = include_bytes!(env!("PHI3_SECONDARYSERVICE"));
#[cfg(phikernel_dual_service)]
const SECONDARY_SERVICE_MANIFEST: &[u8] = include_bytes!(env!("PHI3_SECONDARYSERVICE_MANIFEST"));
const INSTALLER: &[u8] = include_bytes!(env!("PHI3_INSTALLER"));
const INSTALLER_MANIFEST: &[u8] = include_bytes!(env!("PHI3_INSTALLER_MANIFEST"));
const STORAGE: &[u8] = include_bytes!(env!("PHI3_STORAGE"));
const CLIENT: &[u8] = include_bytes!(env!("PHI3_CLIENT"));
const PROBE: &[u8] = include_bytes!(env!("PHI3_PROBE"));
const COMPUTE: &[u8] = include_bytes!(env!("PHI3_COMPUTE"));
const HARDWARE_PROBE: &[u8] = include_bytes!(env!("PHI3_HARDWAREPROBE"));
fn dual_execute() -> bool { matches!(crate::MODE, "r03-dual-execute" | "r03-dual-exchange" | "r03-dual-service" | "r03-dual-nic-retire" | "r03-dual-nic-dma-retire" | "r03-dual-nic-restart" | "r03-dual-nic-dma-restart") }
fn dual_exchange() -> bool { crate::MODE == "r03-dual-exchange" }
fn dual_service() -> bool { matches!(crate::MODE, "r03-dual-service" | "r03-dual-nic-retire" | "r03-dual-nic-dma-retire" | "r03-dual-nic-restart" | "r03-dual-nic-dma-restart") }
fn nic_retire() -> bool { matches!(crate::MODE, "r03-dual-nic-retire" | "r03-dual-nic-dma-retire" | "r03-dual-nic-restart" | "r03-dual-nic-dma-restart") }
fn nic_dma_retire() -> bool { matches!(crate::MODE, "r03-dual-nic-dma-retire" | "r03-dual-nic-dma-restart") }
fn nic_restart() -> bool { matches!(crate::MODE, "r03-dual-nic-restart" | "r03-dual-nic-dma-restart") }
fn network() -> bool {
    crate::MODE == "r03-network"
}
const MANIFESTS: [&[u8]; 6] = [
    include_bytes!(env!("PHI3_DRIVER_MANIFEST")),
    include_bytes!(env!("PHI3_STORAGE_MANIFEST")),
    include_bytes!(env!("PHI3_CLIENT_MANIFEST")),
    include_bytes!(env!("PHI3_PROBE_MANIFEST")),
    include_bytes!(env!("PHI3_COMPUTE_MANIFEST")),
    include_bytes!(env!("PHI3_HARDWAREPROBE_MANIFEST")),
];
struct Hex([u8; 32]);
impl fmt::Display for Hex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{:02x}", b)?;
        }
        Ok(())
    }
}
#[derive(Clone, Copy, PartialEq)]
enum Wait {
    None,
    Receive(u64),
    Irq(u64),
    Service(u64),
    Client,
    Installer,
    NicRecovery(u64),
}
#[derive(Clone, Copy)]
struct Task {
    space: Space,
    frame: arch::Frame,
    fx: arch::Fx,
    pid: u64,
    uid: u32,
    rights: u64,
    device_cap: u64,
    wait: Wait,
    mailbox: [p::Envelope; 4],
    messages: usize,
    reports: u64,
    epoch: u64,
}
impl Task {
    const EMPTY: Self = Self {
        space: Space::EMPTY,
        frame: arch::Frame::EMPTY,
        fx: arch::Fx::ZERO,
        pid: 0,
        uid: 0,
        rights: 0,
        device_cap: 0,
        wait: Wait::None,
        mailbox: [p::Envelope::EMPTY; 4],
        messages: 0,
        reports: 0,
        epoch: 0,
    };
}
#[derive(Clone, Copy)]
struct Reply {
    owner: u64,
    target: usize,
    id: u64,
    operation: u64,
    generation: u32,
    live: bool,
    expires: u64,
}
impl Reply {
    const EMPTY: Self = Self {
        owner: 0,
        target: 0,
        id: 0,
        operation: 0,
        generation: 0,
        live: false,
        expires: 0,
    };
}
pub struct Runtime {
    pub memory: Memory,
    device: Device,
    secondary: Option<Device>,
    #[cfg(phikernel_secondary_stage)]
    secondary_stage: Option<Space>,
    #[cfg(phikernel_secondary_stage)]
    secondary_frames: Option<[u64; p::DMA_PAGES]>,
    iommu: Iommu,
    tasks: [Task; COUNT],
    scheduler: Scheduler<COUNT>,
    current: Option<usize>,
    replies: [Reply; 32],
    cookie: u32,
    case: u64,
    irq_routes: irq_routes::Ledger,
    primary_irq: Option<irq_routes::Route>,
    secondary_irq: Option<irq_routes::Route>,
    secondary_irq_count: u64,
    secondary_tx_done: bool,
    secondary_rx_challenge: Option<[u64; 2]>,
    secondary_exchange_done: bool,
    secondary_service_ready: bool,
    secondary_service_clean: bool,
    secondary_closed: bool,
    secondary_fault_armed: bool,
    secondary_fence: Option<irq_routes::RestartFence>,
    secondary_recovered: bool,
    secondary_retired_irqs: u64,
    restart_fence: Option<irq_routes::RestartFence>,
    irq_total: u64,
    drivers: driver_lifecycle::Ledger,
    fs_ready: bool,
    fs_readonly: bool,
    fs_cleanup: bool,
    client_done: bool,
    probe_done: bool,
    compute_done: bool,
    idle: arch::Frame,
    idle_fx: arch::Fx,
    baseline: usize,
    retired_cpu: u64,
    tpm: Option<super::tpm::Tpm>,
    applications: u64,
    app_reports: u64,
    pending_exit: [u64; COUNT],
    installer: bool,
    install_cut: bool,
    installer_ready: bool,
    installer_done: bool,
}
impl Runtime {
    pub fn new(mut memory: Memory, device: Device, secondary: Option<Device>, iommu: Iommu) -> Self {
        let nonce = io::boot_nonce().unwrap_or_else(|| fail("R03_NONCE"));
        let seed = nonce[..8]
            .iter()
            .fold(0u32, |v, &b| (v << 4) | (b as char).to_digit(16).unwrap())
            & 0x3fff_ffff;
        let setting = io::boot_setting(b"opt/phikernel/r03-case")
            .unwrap_or_else(|| fail("R03_CASE_REQUIRED"));
        if network()
            && !matches!(
                setting.as_slice(),
                b"network" | b"network-no-peer" | b"driver-fault" | b"dma-fault"
            )
        {
            fail("NETWORK_CASE_UNKNOWN");
        }
        let case = match setting.as_slice() {
            b"network" if network() => 1,
            b"network-no-peer" if network() => 2,
            b"format" => 1,
            b"restart" => 2,
            b"interrupt" => 3,
            b"recover" => 4,
            b"corrupt" => 5,
            b"driver-fault" => 6,
            b"dma-fault" => 7,
            b"recovery" => 8,
            b"update" => 9,
            b"rollback" => 10,
            b"rollback-replay" => 11,
            b"rollback-wrong-nonce" => 12,
            b"disk-rollback" => 13,
            _ => fail("R03_CASE_UNKNOWN"),
        };
        if matches!(crate::MODE, "r03-dual-discovery" | "r03-dual-grant" | "r03-dual-execute" | "r03-dual-exchange" | "r03-dual-service" | "r03-dual-nic-retire" | "r03-dual-nic-dma-retire" | "r03-dual-nic-restart" | "r03-dual-nic-dma-restart") && !(matches!(case, 1 | 7) || (dual_service() && case == 6)) {
            fail("R04_DUAL_DISCOVERY_CASE");
        }
        if nic_retire() && case != 1 { fail("R04_NIC_RETIRE_CASE"); }
        if dual_execute() && case != 1 && !(dual_service() && matches!(case, 6 | 7)) { fail("R04_SECONDARY_EXEC_CASE"); }
        let tpm = if case >= 9 {
            Some(super::tpm::Tpm::new(&mut memory, case == 9))
        } else {
            None
        };
        let install = if super::boot_context::present()
            && !super::boot_context::readonly()
            && matches!(crate::MODE, "r03-kernel-v1" | "r03-kernel-v2")
        {
            io::boot_setting(b"opt/phikernel/installer")
        } else {
            None
        };
        let installer = install
            .as_ref()
            .is_some_and(|s| matches!(s.as_slice(), b"stage" | b"cut"));
        let install_cut = install.as_ref().is_some_and(|s| s.as_slice() == b"cut");
        let baseline = memory.allocated();
        let mut drivers = driver_lifecycle::Ledger::new();
        drivers.configure(super::device::selected_profile(), u64::from(matches!(case, 6 | 7)))
            .unwrap_or_else(|_| fail("R03_DRIVER_LIFECYCLE_CONFIG"));
        let mut replies = [Reply::EMPTY; 32];
        for r in &mut replies {
            r.generation = seed;
        }
        Self {
            memory,
            device,
            secondary,
            #[cfg(phikernel_secondary_stage)]
            secondary_stage: None,
            #[cfg(phikernel_secondary_stage)]
            secondary_frames: None,
            iommu,
            tasks: [Task::EMPTY; COUNT],
            scheduler: Scheduler::new(),
            current: None,
            replies,
            cookie: seed,
            case,
            irq_routes: irq_routes::Ledger::new(),
            primary_irq: None,
            secondary_irq: None,
            secondary_irq_count: 0,
            secondary_tx_done: false,
            secondary_rx_challenge: None,
            secondary_exchange_done: false,
            secondary_service_ready: false,
            secondary_service_clean: false,
            secondary_closed: false,
            secondary_fault_armed: false,
            secondary_fence: None,
            secondary_recovered: false,
            secondary_retired_irqs: 0,
            restart_fence: None,
            irq_total: 0,
            drivers,
            fs_ready: false,
            fs_readonly: super::boot_context::readonly()
                || crate::MODE == "r03-recovery"
                || matches!(case, 8 | 10 | 11 | 12 | 13),
            fs_cleanup: false,
            client_done: false,
            probe_done: false,
            compute_done: false,
            idle: arch::idle_frame(),
            idle_fx: arch::default_fx(),
            baseline,
            retired_cpu: 0,
            tpm,
            applications: 0,
            app_reports: 0,
            pending_exit: [0; COUNT],
            installer,
            install_cut,
            installer_ready: false,
            installer_done: !installer,
        }
    }
    fn driver_slot(&self) -> usize {
        self.drivers.scheduler_slot(BDF, COUNT)
            .unwrap_or_else(|_| fail("R03_DRIVER_SLOT_DENIED"))
    }
    fn active_driver_slot(&self, route: irq_routes::Route) -> usize {
        let slot = self.drivers.active_slot(route.requester, route.owner, route.generation, COUNT)
            .unwrap_or_else(|_| fail("R03_DRIVER_SLOT_IDENTITY"));
        if self.tasks[slot].pid != route.owner
            || !matches!(self.scheduler.states[slot], State::Running | State::Runnable | State::Blocked)
        {
            fail("R03_DRIVER_SLOT_STATE");
        }
        slot
    }
    fn driver(&self) -> &driver_lifecycle::Lifecycle {
        self.drivers.get(BDF).unwrap_or_else(|_| fail("R03_DRIVER_LIFECYCLE_DENIED"))
    }
    fn driver_mut(&mut self) -> &mut driver_lifecycle::Lifecycle {
        self.drivers.get_mut(BDF).unwrap_or_else(|_| fail("R03_DRIVER_LIFECYCLE_DENIED"))
    }
    fn image(role: usize) -> (&'static [u8], &'static [u8]) {
        match role {
            0 => (DRIVER, MANIFESTS[0]),
            1 => (STORAGE, MANIFESTS[1]),
            2 => (CLIENT, MANIFESTS[2]),
            3 => (PROBE, MANIFESTS[3]),
            6 => (HARDWARE_PROBE, MANIFESTS[5]),
            7 => (INSTALLER, INSTALLER_MANIFEST),
            #[cfg(phikernel_dual_service)]
            9 => (SECONDARY_SERVICE, SECONDARY_SERVICE_MANIFEST),
            _ => (COMPUTE, MANIFESTS[4]),
        }
    }
    fn admit(&mut self, role: usize) {
        if role >= 8 && !(dual_service() && role == 9) { fail("R04_RESERVED_SLOT_DENIED"); }
        let (image, raw) = Self::image(role);
        let manifest = signed::authenticate(raw, image, &signed::DEVELOPMENT_ROOT)
            .unwrap_or_else(|_| fail("R03_BOOT_IMAGE_SIGNATURE"));
        let pid = 100 + role as u64 + if role == self.driver_slot() { self.driver().restarts() * 1000 } else { 0 };
        let uid = match role {
            0 | 1 | 7 | 9 => 0,
            2 => 1001,
            3 => 1002,
            6 => 1004,
            _ => 1003,
        };
        let rights = if network() {
            match role {
                0 => signed::NETWORK | signed::MMIO | signed::DMA | signed::IRQ,
                1 => signed::RAW_NETWORK | signed::NETWORK,
                2 => signed::NETWORK,
                _ => 0,
            }
        } else {
            match role {
                0 => 15,
                1 => signed::BLOCK | signed::FS_READ | signed::FS_WRITE,
                2 => signed::FS_READ | signed::FS_WRITE | signed::UPDATE | if dual_service() { signed::NETWORK } else { 0 },
                9 if dual_service() => signed::NETWORK | signed::RAW_NETWORK,
                7 => signed::FS_READ | signed::FS_WRITE | signed::BOOT_INSTALL,
                _ => signed::FS_READ,
            }
        };
        if manifest.kind
            != (if role == self.driver_slot() {
                signed::DRIVER_IMAGE
            } else {
                signed::USER_IMAGE
            })
            || manifest.rights != rights
            || manifest.uid != uid
        {
            fail("R03_BOOT_ROLE_MANIFEST");
        }
        let driver_warrant = if role == self.driver_slot() {
            Some(signed::authenticate_driver(
                raw, image, &signed::DEVELOPMENT_ROOT, super::device::selected_profile(),
            ).unwrap_or_else(|_| fail("R03_DRIVER_WARRANT")))
        } else {
            None
        };
        if role == 7 && (!self.installer || super::boot_context::readonly()) {
            fail("BOOT_INSTALLER_ADMISSION");
        }
        let space = self
            .memory
            .create(pid, image)
            .unwrap_or_else(|_| fail("R03_EXECUTABLE_LOAD"));
        let mut frame = arch::Frame {
            rip: space.entry,
            cs: arch::USER_CS,
            ss: arch::USER_SS,
            rsp: p::STACK_TOP - 8,
            flags: 0x202,
            ..arch::Frame::EMPTY
        };
        frame.regs[8] = role as u64;
        let device_cap = if role == self.driver_slot() {
            ((self.cookie as u64 + self.device.generation + 1) << 8) | 0xd0
        } else {
            0
        };
        self.tasks[role] = Task {
            space,
            frame,
            fx: arch::default_fx(),
            pid,
            uid,
            rights,
            device_cap,
            epoch: manifest.epoch,
            ..Task::EMPTY
        };
        if role == self.driver_slot() {
            self.device
                .assign(&mut self.memory, &mut self.tasks[role].space, &mut self.iommu,
                    driver_warrant.unwrap_or_else(|| fail("R03_DRIVER_WARRANT")));
            self.primary_irq = Some(self.irq_routes.activate(
                super::device::selected_profile(), pid, self.device.generation,
            ).unwrap_or_else(|_| fail("R03_IRQ_ROUTE_ADMISSION")));
            let generation = self.device.generation;
            self.driver_mut().admit(super::device::selected_profile(), pid, generation)
                .unwrap_or_else(|_| fail("R03_DRIVER_LIFECYCLE_ADMISSION"));
        }
        self.scheduler
            .admit(role)
            .unwrap_or_else(|_| fail("R03_ADMISSION_STATE"));
        emit("r03_process_admit",format_args!(",\"slot\":{},\"pid\":{},\"uid\":{},\"root\":{},\"entry\":{},\"rights\":{},\"image_sha256\":\"{}\",\"signature_verified\":true",role,pid,uid,space.root,space.entry,rights,Hex(hash(image))));
    }
    fn verify_secondary_denial(&self, stage: u64) {
        if !matches!(crate::MODE, "r03-dual-discovery" | "r03-dual-grant" | "r03-dual-execute" | "r03-dual-exchange" | "r03-dual-service" | "r03-dual-nic-retire" | "r03-dual-nic-dma-retire" | "r03-dual-nic-restart" | "r03-dual-nic-dma-restart") { return; }
        let nic = self.secondary.as_ref().unwrap_or_else(|| fail("R04_SECONDARY_MISSING"));
        if COUNT != 10 || !nic.dormant_secondary() || !self.iommu.secondary_absent()
            || self.memory.owned(901) != 0 || self.secondary_irq.is_some()
            || (if dual_execute() && stage == 1 {
                !self.drivers.closed() || self.scheduler.states.get(8) != Some(&if nic_retire() && !nic_restart() { State::Faulted } else { State::Terminated })
                    || !self.tasks.get(8).is_some_and(|t| t.device_cap == 0)
                    || self.memory.owned(108) != 0 || self.memory.owned(1108) != 0
                    || (if dual_service() {
                        self.scheduler.states.get(9) != Some(&State::Terminated)
                            || !self.tasks.get(9).is_some_and(|t| t.pid == 109 && t.device_cap == 0)
                            || self.memory.owned(109) != 0
                    } else {
                        self.scheduler.states.get(9) != Some(&State::Empty)
                            || !self.tasks.get(9).is_some_and(|t| t.pid == 0)
                    })
            } else {
                self.drivers.get(48).is_ok()
                    || (8..COUNT).any(|i| self.scheduler.states[i] != State::Empty
                        || self.tasks[i].pid != 0 || self.tasks[i].device_cap != 0)
            })
        {
            fail("R04_SECONDARY_AUTHORITY_LEAK");
        }
        emit("r04_secondary_denied", format_args!(
            ",\"stage\":{},\"bdf\":48,\"vendor\":6900,\"device_id\":4161,\"slots\":{},\"reset\":true,\"bus_master_disabled\":true,\"msix_disabled\":true,\"context_absent\":true,\"irte_absent\":true,\"dma_pages\":0,\"driver_admitted\":false", stage, COUNT));
    }
    /// Authenticate the actual secondary NIC ELF, prepare its owned address
    /// space, but do not publish any scheduler, IPC or device capability.
    #[cfg(phikernel_secondary_stage)]
    fn stage_secondary(&mut self) {
        use signed::DriverProfile::*;
        let pid = 108;
        let profile = SecondaryNetwork;
        if !matches!(crate::MODE, "r03-dual-discovery" | "r03-dual-grant" | "r03-dual-execute" | "r03-dual-exchange" | "r03-dual-service" | "r03-dual-nic-retire" | "r03-dual-nic-dma-retire" | "r03-dual-nic-restart" | "r03-dual-nic-dma-restart") || self.secondary_stage.is_some()
            || self.tasks[8].pid != 0 || self.scheduler.states[8] != State::Empty
            || self.memory.owned(pid) != 0 || !self.device.live
            || !self.secondary.as_ref().is_some_and(Device::dormant_secondary)
            || !self.iommu.secondary_absent()
        {
            fail("R04_SECONDARY_STAGE_STATE");
        }
        let warrant = signed::authenticate_driver(SECONDARY_MANIFEST, SECONDARY_DRIVER,
            &signed::DEVELOPMENT_ROOT, profile)
            .unwrap_or_else(|_| fail("R04_SECONDARY_STAGE_SIGNATURE"));
        let manifest = signed::authenticate(SECONDARY_MANIFEST, SECONDARY_DRIVER, &signed::DEVELOPMENT_ROOT)
            .unwrap_or_else(|_| fail("R04_SECONDARY_STAGE_SIGNATURE"));
        if warrant.profile() != profile
            || signed::authenticate_driver(SECONDARY_MANIFEST, SECONDARY_DRIVER,
                &signed::DEVELOPMENT_ROOT, PrimaryNetwork).is_ok()
            || signed::authenticate_driver(SECONDARY_MANIFEST, SECONDARY_DRIVER,
                &signed::DEVELOPMENT_ROOT, PrimaryBlock).is_ok()
            || signed::authenticate_driver(MANIFESTS[0], DRIVER,
                &signed::DEVELOPMENT_ROOT, profile).is_ok()
        {
            fail("R04_SECONDARY_STAGE_SUBSTITUTION");
        }
        let mut tampered = [0u8; 192];
        if SECONDARY_MANIFEST.len() != tampered.len() { fail("R04_SECONDARY_STAGE_SIGNATURE"); }
        tampered.copy_from_slice(SECONDARY_MANIFEST);
        tampered[191] ^= 1;
        if signed::authenticate_driver(&tampered, SECONDARY_DRIVER,
            &signed::DEVELOPMENT_ROOT, profile).is_ok()
        {
            fail("R04_SECONDARY_STAGE_TAMPER");
        }
        let before = self.memory.allocated();
        let space = self.memory.create(pid, SECONDARY_DRIVER)
            .unwrap_or_else(|_| fail("R04_SECONDARY_STAGE_ELF"));
        let pages = self.memory.owned(pid);
        if pages == 0 || self.memory.allocated() != before + pages
            || space.owner != pid || space.root == self.memory.root
            || self.tasks.iter().any(|task| task.pid != 0 && task.space.root == space.root)
            || self.memory.validate(&space, space.entry, 1, false).is_err()
            || self.memory.validate(&space, space.entry, 1, true).is_ok()
            || (0..4).any(|i| self.memory.validate(&space, p::MMIO + i * 4096, 1, false).is_ok())
            || (0..p::DMA_PAGES).any(|i| self.memory.validate(&space, p::DMA + i as u64 * 4096, 1, false).is_ok())
            || !self.iommu.secondary_absent() || self.memory.owned(901) != 0
        {
            fail("R04_SECONDARY_STAGE_ISOLATION");
        }
        self.secondary_stage = Some(space);
        emit("r04_secondary_stage", format_args!(
            ",\"bdf\":48,\"slot\":8,\"owner\":{},\"root\":{},\"entry\":{},\"pages\":{},\"rights\":{},\"uid\":{},\"epoch\":{},\"image_sha256\":\"{}\",\"manifest_sha256\":\"{}\",\"signature_verified\":true,\"substitution_denied\":true,\"tamper_denied\":true,\"mmio_mapped\":false,\"dma_mapped\":false,\"scheduled\":false",
            pid, space.root, space.entry, pages, manifest.rights, manifest.uid, manifest.epoch,
            Hex(hash(SECONDARY_DRIVER)), Hex(hash(SECONDARY_MANIFEST))));
        if crate::MODE == "r03-dual-grant" || dual_execute() {
            let nic = self.secondary.as_ref().unwrap_or_else(|| fail("R04_SECONDARY_MISSING"));
            self.secondary_frames = Some(self.iommu.prepare_secondary(&mut self.memory, nic, warrant));
            self.check_secondary_tables(0);
            if dual_execute() { self.activate_secondary(warrant); }
        }
    }
    #[cfg(phikernel_secondary_stage)]
    fn activate_secondary(&mut self, warrant: signed::DriverWarrant) {
        let profile = signed::DriverProfile::SecondaryNetwork;
        let mut space = self.secondary_stage.take().unwrap_or_else(|| fail("R04_SECONDARY_STAGE_MISSING"));
        let frames = self.secondary_frames.as_ref().unwrap_or_else(|| fail("R04_SECONDARY_TABLE_MISSING"));
        let nic = self.secondary.as_mut().unwrap_or_else(|| fail("R04_SECONDARY_MISSING"));
        if self.scheduler.states[8] != State::Empty || !self.device.live
            || frames.iter().any(|p| self.device.dma.contains(p))
        { fail("R04_SECONDARY_EXEC_STATE"); }
        let generation = nic.generation + 1;
        let pid = if generation == 1 { 108 } else { 1108 };
        if space.owner != pid || (generation != 1 && !(nic_restart() && generation == 2)) {
            fail("R04_SECONDARY_READMIT_IDENTITY");
        }
        nic.enable_secondary(&mut self.memory, &mut space, &self.iommu, frames, warrant);
        if generation == 1 {
            self.drivers.configure(profile, u64::from(nic_restart())).unwrap_or_else(|_| fail("R04_SECONDARY_LIFECYCLE"));
        }
        self.drivers.get_mut(48).unwrap().admit(profile, pid, generation)
            .unwrap_or_else(|_| fail("R04_SECONDARY_LIFECYCLE"));
        self.secondary_irq = Some(self.irq_routes.activate(profile, pid, generation)
            .unwrap_or_else(|_| fail("R04_SECONDARY_IRQ")));
        let mut frame = arch::Frame { rip: space.entry, cs: arch::USER_CS, ss: arch::USER_SS,
            rsp: p::STACK_TOP - 8, flags: 0x202, ..arch::Frame::EMPTY };
        frame.regs[8] = 8;
        let cap = ((self.cookie as u64 + generation) << 8) | 0xd1;
        self.tasks[8] = Task { space, frame, fx: arch::default_fx(), pid,
            uid: 0, rights: profile.resources().rights, device_cap: cap, epoch: 1, ..Task::EMPTY };
        self.scheduler.admit(8).unwrap_or_else(|_| fail("R04_SECONDARY_SCHEDULER"));
        emit("r04_secondary_enabled", format_args!(
            ",\"bdf\":48,\"owner\":{},\"generation\":{},\"vector\":66,\"dma_pages\":{},\"primary_generation\":{},\"mmio_mapped\":true,\"bus_master_enabled\":true",
            pid,generation,p::DMA_PAGES, self.device.generation));
        emit("r03_process_admit",format_args!(",\"slot\":8,\"pid\":{},\"uid\":0,\"root\":{},\"entry\":{},\"rights\":71,\"image_sha256\":\"{}\",\"signature_verified\":true",pid,space.root,space.entry,Hex(hash(SECONDARY_DRIVER))));
    }
    #[cfg(phikernel_secondary_stage)]
    fn retire_secondary_execution(&mut self, fault: bool) {
        if !dual_execute() || (!fault && self.secondary_closed && !nic_restart()) { return; }
        if !nic_restart() && fault != nic_retire() { fail("R04_SECONDARY_RETIRE_MODE"); }
        let route = self.secondary_irq.take().unwrap_or_else(|| fail("R04_SECONDARY_IRQ"));
        if (!(nic_restart() && fault) && (!self.secondary_tx_done || self.secondary_irq_count == 0))
            || (nic_restart() && ((fault && route.generation != 1) || (!fault && (route.generation != 2 || !self.secondary_recovered))))
            || (dual_exchange() && !self.secondary_exchange_done)
            || self.active_driver_slot(route) != 8
            || (if fault {
                !self.secondary_fault_armed
                    || (!nic_dma_retire() && self.scheduler.states[8] != State::Running)
            } else { self.scheduler.states[8] != State::Blocked })
            || !self.device.live
        { fail("R04_SECONDARY_EXEC_COMPLETION"); }
        let frames = self.secondary_frames.take().unwrap_or_else(|| fail("R04_SECONDARY_TABLE_MISSING"));
        let nic = self.secondary.as_mut().unwrap_or_else(|| fail("R04_SECONDARY_MISSING"));
        nic.stop_secondary();
        self.iommu.release_secondary(&mut self.memory, nic, &frames);
        self.irq_routes.retire(route).unwrap_or_else(|_| fail("R04_SECONDARY_IRQ_RETIRE"));
        self.drivers.get_mut(48).unwrap().retire(route.owner, route.generation, fault)
            .unwrap_or_else(|_| fail("R04_SECONDARY_LIFECYCLE"));
        self.tasks[8].device_cap = 0;
        if !self.iommu.binding_matches(super::device::selected_profile(), self.device.generation, &self.device.dma)
            || self.memory.owned(900) != p::DMA_PAGES || !nic.dormant_secondary()
        { fail("R04_PRIMARY_AUTHORITY_DISTURBED"); }
        emit("r04_secondary_tables_release", format_args!(
            ",\"owner\":901,\"pages_reclaimed\":{},\"primary_generation\":{},\"primary_preserved\":true,\"secondary_absent\":true",
            p::DMA_PAGES, self.device.generation));
        let root = self.tasks[8].space.root;
        let pages = self.memory.owned(route.owner);
        self.finish(8, fault, if fault {
            if nic_dma_retire() { "SECONDARY_DMA_FAULT" } else { "SECONDARY_CPU_FAULT" }
        } else { "OPERATOR_VM_TEARDOWN" });
        if fault {
            if nic_restart() {
                // For DMA faults collect_dma_fault still owns the matching
                // retirement record. Start the quiet fence only after drain.
                if !nic_dma_retire() {
                    if self.iommu.fault().is_some() { fail("R04_SECONDARY_UNEXPECTED_DMA_FAULT"); }
                    self.secondary_fence = Some(irq_routes::RestartFence::new(self.scheduler.ticks));
                }
            } else {
                self.drivers.get_mut(48).unwrap().close_faulted(108, 1)
                    .unwrap_or_else(|_| fail("R04_SECONDARY_FAULT_CLOSE"));
            }
            self.secondary_closed = true;
        } else if nic_restart() { self.secondary_closed = true; }
        if self.memory.owned(route.owner) != 0 { fail("R04_SECONDARY_STAGE_RECLAIM"); }
        emit("r04_secondary_stage_release", format_args!(
            ",\"owner\":{},\"root\":{},\"pages_reclaimed\":{},\"owner_pages\":0,\"scheduled\":true",route.owner,root,pages));
        if fault && !nic_dma_retire() { self.check_storage_peer(1); }
    }
    #[cfg(phikernel_secondary_stage)]
    fn check_storage_peer(&self, stage: u64) {
        if !nic_retire() || stage > 2 || (!self.secondary_tx_done && !(nic_restart() && stage < 2)) || !self.fs_ready
            || !self.device.live || self.device.generation != 1 || !self.device.canary_ok()
            || !self.driver().ready() || self.driver().faults() != 0 || self.driver().restarts() != 0
            || self.tasks[0].pid != 100 || self.tasks[1].pid != 101
            || self.active_driver_slot(self.primary_irq.unwrap_or_else(|| fail("R04_PRIMARY_IRQ"))) != 0
            || !matches!(self.scheduler.states[1], State::Running | State::Runnable | State::Blocked)
            || self.memory.owned(100) == 0 || self.memory.owned(101) == 0
            || self.memory.owned(900) != p::DMA_PAGES
            || !self.iommu.binding_matches(super::device::selected_profile(), 1, &self.device.dma)
        { fail("R04_STORAGE_PEER_DISTURBED"); }
        let nic = self.secondary.as_ref().unwrap_or_else(|| fail("R04_SECONDARY_MISSING"));
        if stage == 0 {
            if self.secondary_closed || !nic.live || self.secondary_irq.is_none()
                || !self.iommu.binding_matches(signed::DriverProfile::SecondaryNetwork, 1, &nic.dma)
                || nic.dma.iter().any(|page| self.device.dma.contains(page))
            { fail("R04_SECONDARY_PREFAULT_STATE"); }
        } else if !self.secondary_closed || !nic.dormant_secondary() || self.secondary_irq.is_some()
            || !self.iommu.secondary_absent() || self.memory.owned(901) != 0
            || self.memory.owned(108) != 0 || self.memory.owned(1108) != 0 || self.tasks[8].device_cap != 0
            || self.scheduler.states[8] != (if nic_restart() && stage == 2 { State::Terminated } else { State::Faulted })
            || !self.drivers.get(48).is_ok_and(|l| l.faults() == 1
                && l.restarts() == u64::from(nic_restart() && stage == 2)
                && l.can_restart() == (nic_restart() && stage == 1))
        { fail("R04_SECONDARY_POSTFAULT_STATE"); }
        let mut identity = [0u8; p::DMA_PAGES * 8];
        for (i, frame) in self.device.dma.iter().enumerate() {
            identity[i*8..i*8+8].copy_from_slice(&frame.to_le_bytes());
        }
        emit("r04_storage_peer", format_args!(
            ",\"stage\":{},\"driver_pid\":100,\"driver_root\":{},\"service_pid\":101,\"service_root\":{},\"generation\":1,\"dma_sha256\":\"{}\",\"dma_pages\":32,\"irq_count\":{},\"binding_verified\":true,\"nic_retired\":{}",
            stage,self.tasks[0].space.root,self.tasks[1].space.root,Hex(hash(&identity)),self.irq_total,self.secondary_closed));
    }
    #[cfg(phikernel_secondary_stage)]
    fn check_secondary_tables(&self, stage: u64) {
        if crate::MODE != "r03-dual-grant" && !(dual_execute() && stage == 0) { return; }
        let nic = self.secondary.as_ref().unwrap_or_else(|| fail("R04_SECONDARY_MISSING"));
        let frames = self.secondary_frames.as_ref().unwrap_or_else(|| fail("R04_SECONDARY_TABLE_MISSING"));
        let space = self.secondary_stage.as_ref().unwrap_or_else(|| fail("R04_SECONDARY_STAGE_MISSING"));
        if !self.device.live || !nic.dormant_secondary()
            || !self.iommu.binding_matches(super::device::selected_profile(), self.device.generation, &self.device.dma)
            || !self.iommu.binding_matches(signed::DriverProfile::SecondaryNetwork, 1, frames)
            || self.memory.owned(900) != p::DMA_PAGES || self.memory.owned(901) != p::DMA_PAGES
            || frames.iter().any(|page| self.device.dma.contains(page))
            || self.tasks[8].pid != 0 || self.scheduler.states[8] != State::Empty
            || self.drivers.get(48).is_ok()
            || (0..4).any(|i| self.memory.validate(space, p::MMIO + i * 4096, 1, false).is_ok())
            || (0..p::DMA_PAGES).any(|i| self.memory.validate(space, p::DMA + i as u64 * 4096, 1, false).is_ok())
        {
            fail("R04_SECONDARY_TABLE_ISOLATION");
        }
        emit("r04_secondary_tables", format_args!(
            ",\"stage\":{},\"primary_generation\":{},\"secondary_generation\":1,\"owner\":901,\"pages\":{},\"domain\":2,\"irte\":1,\"vector\":66,\"disjoint\":true,\"context_present\":true,\"irte_present\":true,\"nic_reset\":true,\"bus_master_disabled\":true,\"scheduled\":false",
            stage, self.device.generation, p::DMA_PAGES));
    }
    #[cfg(phikernel_secondary_stage)]
    fn retire_secondary_tables(&mut self) {
        if crate::MODE != "r03-dual-grant" { return; }
        self.check_secondary_tables(2);
        let frames = self.secondary_frames.take().unwrap_or_else(|| fail("R04_SECONDARY_TABLE_MISSING"));
        let nic = self.secondary.as_ref().unwrap_or_else(|| fail("R04_SECONDARY_MISSING"));
        self.iommu.release_secondary(&mut self.memory, nic, &frames);
        if !self.iommu.binding_matches(super::device::selected_profile(), self.device.generation, &self.device.dma)
            || self.memory.owned(900) != p::DMA_PAGES || !nic.dormant_secondary()
        {
            fail("R04_PRIMARY_AUTHORITY_DISTURBED");
        }
        emit("r04_secondary_tables_release", format_args!(
            ",\"owner\":901,\"pages_reclaimed\":{},\"primary_generation\":{},\"primary_preserved\":true,\"secondary_absent\":true",
            p::DMA_PAGES, self.device.generation));
    }
    #[cfg(phikernel_secondary_stage)]
    fn release_secondary_stage(&mut self) {
        let space = self.secondary_stage.take().unwrap_or_else(|| fail("R04_SECONDARY_STAGE_MISSING"));
        if self.tasks[8].pid != 0 || self.scheduler.states[8] != State::Empty
            || !self.iommu.secondary_absent() || self.memory.owned(901) != 0
            || !self.secondary.as_ref().is_some_and(Device::dormant_secondary)
        {
            fail("R04_SECONDARY_STAGE_AUTHORITY_LEAK");
        }
        let before = self.memory.allocated();
        let pages = self.memory.owned(space.owner);
        let reclaimed = self.memory.release_owner(space.owner);
        if pages == 0 || reclaimed != pages || self.memory.owned(space.owner) != 0
            || self.memory.allocated() + reclaimed != before
        {
            fail("R04_SECONDARY_STAGE_RECLAIM");
        }
        emit("r04_secondary_stage_release", format_args!(
            ",\"owner\":{},\"root\":{},\"pages_reclaimed\":{},\"owner_pages\":0,\"scheduled\":false",
            space.owner, space.root, reclaimed));
    }
    pub fn initialize(&mut self) {
        self.verify_secondary_denial(0);
        for i in [0, 1, 2, 3, 4, 6] {
            self.admit(i);
        }
        if self.installer {
            self.admit(7);
        }
        #[cfg(phikernel_secondary_stage)]
        self.stage_secondary();
        if dual_service() { self.admit(9); }
        emit("r03_services_start",format_args!(",\"case\":{},\"processes\":{},\"kernel_handles_files\":false,\"kernel_drives_block_queue\":false,\"models_privileged\":false",self.case,6+self.installer as usize+dual_execute() as usize+dual_service() as usize));
    }
    fn returned(&self, i: usize) -> *const arch::Return {
        arch::return_to(
            &self.tasks[i].frame,
            self.tasks[i].space.root,
            &self.tasks[i].fx,
        )
    }
    pub fn dispatch(&mut self, previous: Option<usize>, reason: &str) -> *const arch::Return {
        if self.restart_fence.is_none() && self.client_done
            && self.probe_done
            && self.compute_done
            && self.fs_cleanup
            && self.installer_done
            && (!dual_execute() || (self.secondary_tx_done && (!dual_exchange() || self.secondary_exchange_done) && self.secondary_irq_count > 0
                && (if nic_retire() && !nic_restart() { self.secondary_closed && self.scheduler.states.get(8) == Some(&State::Faulted) }
                    else { self.scheduler.states.get(8) == Some(&State::Blocked)
                        && self.tasks.get(8).is_some_and(|t| matches!(t.wait, Wait::Receive(_))) })))
            && (!dual_service() || (self.secondary_service_clean
                && self.scheduler.states.get(9) == Some(&State::Blocked)
                && self.tasks.get(9).is_some_and(|t| matches!(t.wait, Wait::Receive(_)))))
            && (2..COUNT).all(|i| {
                (dual_execute() && i == 8) || (dual_service() && i == 9) || matches!(
                    self.scheduler.states[i],
                    State::Empty | State::Terminated | State::Faulted
                )
            })
        {
            self.complete();
        }
        let mask = self.scheduler.mask();
        self.current = self.scheduler.choose();
        if self.current != previous || reason != "syscall" {
            emit(
                "r03_dispatch",
                format_args!(
                    ",\"previous\":{},\"next\":{},\"ready_mask\":{},\"tick\":{},\"reason\":\"{}\"",
                    previous.map_or(-1, |i| i as i64),
                    self.current.map_or(-1, |i| i as i64),
                    mask,
                    self.scheduler.ticks,
                    reason
                ),
            );
        }
        if let Some(i) = self.current {
            self.returned(i)
        } else {
            arch::return_to(&self.idle, self.memory.root, &self.idle_fx)
        }
    }
    pub fn trap(&mut self, f: &arch::Frame, root: u64, address: u64) -> *const arch::Return {
        let previous = self.current;
        if let Some(i) = previous {
            if f.cs != arch::USER_CS
                || f.ss != arch::USER_SS
                || root != self.tasks[i].space.root
                || !arch::trap_stack(f, f.vector)
            {
                fail("R03_TRAP_IDENTITY");
            }
            self.tasks[i].frame = *f;
            self.tasks[i].fx = arch::saved_fx();
            self.tasks[i].frame.flags = (f.flags & 0xcd5) | 0x202;
        } else if f.cs != arch::KERNEL_CS
            || root != self.memory.root
            || !matches!(f.vector, 32 | 65 | 66 | 67)
        {
            fail("R03_KERNEL_EXCEPTION");
        }
        // Entry stubs for reserved vectors are not active device grants.
        // Reject them before DMA recovery can consume a trap.
        if f.vector == 67 || (f.vector == 66 && !dual_execute()) {
            arch::timer_eoi();
            fail("R03_IRQ_ROUTE_INACTIVE");
        }
        // EOI the current device vector before any fault-driven retirement.
        // A completion IRQ can precede the next timer tick.
        if matches!(f.vector, 65 | 66) {
            arch::timer_eoi();
        }
        if f.vector != 32 && self.collect_dma_fault() {
            if !nic_dma_retire() {
                if let Some(i) = previous {
                    if self.scheduler.states[i] == State::Running {
                        self.scheduler.ready(i).unwrap();
                    }
                }
                return self.dispatch(previous, "dma-fault");
            }
            // A NIC DMA fault may be noticed on the healthy driver's IRQ or
            // another process's syscall. Preserve those traps. Only discard
            // a syscall from the just-retired process; never return to its root.
            if previous == Some(8) && !matches!(f.vector, 65 | 66) {
                if f.vector != 128 { fail("R04_SECONDARY_CONCURRENT_CPU_FAULT"); }
                return self.dispatch(previous, "secondary-dma-fault");
            }
        }
        let previous = if nic_dma_retire() && self.secondary_closed && previous == Some(8) {
            None
        } else { previous };
        match f.vector {
            32 => {
                arch::timer_eoi();
                self.scheduler
                    .tick(previous)
                    .unwrap_or_else(|_| fail("R03_SCHEDULER_FAIRNESS"));
                emit(
                    "r03_tick",
                    format_args!(
                        ",\"slot\":{},\"pid\":{},\"tick\":{},\"runnable_mask\":{}",
                        previous.map_or(-1, |n| n as i64),
                        previous.map_or(0, |n| self.tasks[n].pid),
                        self.scheduler.ticks,
                        self.scheduler.mask()
                    ),
                );
                if self.scheduler.ticks > 200000 {
                    fail("R03_WATCHDOG");
                }
                self.collect_dma_fault();
                self.try_restart();
                #[cfg(phikernel_secondary_stage)]
                self.try_secondary_restart();
                if network() || dual_execute() {
                    self.wake_services();
                }
                if let Some(i) = previous {
                    if self.scheduler.states[i] == State::Running {
                        self.scheduler.ready(i).unwrap();
                    }
                }
                self.dispatch(previous, "timer")
            }
            66 if dual_execute() => {
                if nic_retire() && self.secondary_closed {
                    if self.secondary_irq.is_some() || !self.iommu.secondary_absent()
                        || !self.secondary.as_ref().is_some_and(Device::dormant_secondary) {
                        fail("R04_RETIRED_NIC_IRQ_STATE");
                    }
                    if nic_restart() {
                        self.secondary_fence.as_mut().unwrap_or_else(|| fail("R04_SECONDARY_FENCE"))
                            .retired_irq(self.scheduler.ticks).unwrap_or_else(|_| fail("R04_SECONDARY_FENCE_BOUND"));
                    }
                    self.secondary_retired_irqs += 1;
                    if self.secondary_retired_irqs > 64 { fail("R04_RETIRED_NIC_IRQ_BOUND"); }
                    emit("r04_retired_nic_irq", format_args!(",\"vector\":66,\"generation\":1,\"tick\":{}",self.scheduler.ticks));
                    return if let Some(i) = previous { self.returned(i) } else { self.dispatch(previous, "retired-nic-irq") };
                }
                let route = self.irq_routes.deliver(66).unwrap_or_else(|_| fail("R04_SECONDARY_IRQ"));
                let slot = self.active_driver_slot(route);
                if slot != 8 || Some(route) != self.secondary_irq
                    || !self.secondary.as_ref().is_some_and(|n| n.live && n.generation == route.generation)
                { fail("R04_SECONDARY_IRQ_IDENTITY"); }
                self.drivers.get_mut(48).unwrap().interrupt(route.owner, route.generation)
                    .unwrap_or_else(|_| fail("R04_SECONDARY_IRQ_IDENTITY"));
                self.secondary_irq_count = self.secondary_irq_count.checked_add(1)
                    .unwrap_or_else(|| fail("R04_SECONDARY_IRQ_COUNT"));
                emit("r04_secondary_irq", format_args!(
                    ",\"vector\":66,\"generation\":{},\"owner\":{},\"tick\":{}",route.generation,route.owner,self.scheduler.ticks));
                if matches!(self.tasks[slot].wait, Wait::Irq(_)) && self.scheduler.states[slot] == State::Blocked {
                    if !self.irq_routes.take(route).unwrap_or_else(|_| fail("R04_SECONDARY_IRQ")) {
                        fail("R04_SECONDARY_IRQ_EMPTY");
                    }
                    self.tasks[slot].wait = Wait::None;
                    self.tasks[slot].frame.set_ax(0);
                    self.scheduler.ready(slot).unwrap();
                    emit("r03_wake",format_args!(",\"slot\":8,\"kind\":\"IRQ\",\"tick\":{}",self.scheduler.ticks));
                }
                if let Some(i) = previous { self.returned(i) } else { self.dispatch(previous, "secondary-irq") }
            }
            65 => {
                if let Some(fence) = self.restart_fence.as_mut() {
                    if self.device.live || self.primary_irq.is_some() {
                        fail("R03_IRQ_RETIREMENT_LIVE");
                    }
                    fence.retired_irq(self.scheduler.ticks)
                        .unwrap_or_else(|_| fail("R03_IRQ_RETIREMENT_BOUND"));
                    emit("r03_retired_irq", format_args!(
                        ",\"vector\":65,\"generation\":{},\"tick\":{}",
                        self.device.generation, self.scheduler.ticks));
                    return if let Some(i) = previous {
                        self.returned(i)
                    } else {
                        self.dispatch(previous, "retired-device-irq")
                    };
                }
                let route = self.irq_routes.deliver(65)
                    .unwrap_or_else(|_| fail("R03_IRQ_ROUTE_INACTIVE"));
                let slot = self.active_driver_slot(route);
                if Some(route) != self.primary_irq || !self.device.live
                    || slot != self.driver_slot()
                    || route.generation != self.device.generation
                {
                    fail("R03_IRQ_ROUTE_IDENTITY");
                }
                self.driver_mut().interrupt(route.owner, route.generation)
                    .unwrap_or_else(|_| fail("R03_DRIVER_LIFECYCLE_IRQ"));
                self.irq_total = self.irq_total.checked_add(1)
                    .unwrap_or_else(|| fail("R03_IRQ_COUNT_OVERFLOW"));
                emit(
                    "r03_irq",
                    format_args!(
                        ",\"vector\":65,\"generation\":{},\"owner\":{},\"tick\":{}",
                        route.generation, route.owner, self.scheduler.ticks
                    ),
                );
                if matches!(self.tasks[slot].wait, Wait::Irq(_))
                    && self.scheduler.states[slot] == State::Blocked
                {
                    if !self.irq_routes.take(route)
                        .unwrap_or_else(|_| fail("R03_IRQ_ROUTE_IDENTITY"))
                    {
                        fail("R03_IRQ_ROUTE_EMPTY");
                    }
                    self.tasks[slot].wait = Wait::None;
                    self.tasks[slot].frame.set_ax(0);
                    self.scheduler.ready(slot).unwrap();
                    emit(
                        "r03_wake",
                        format_args!(
                            ",\"slot\":{},\"kind\":\"IRQ\",\"tick\":{}",
                            slot, self.scheduler.ticks
                        ),
                    );
                }
                if let Some(i) = previous {
                    self.returned(i)
                } else {
                    self.dispatch(previous, "device-irq")
                }
            }
            128 => {
                let i = previous.unwrap_or_else(|| fail("R03_KERNEL_SYSCALL"));
                if self.syscall(i) {
                    self.returned(i)
                } else {
                    self.dispatch(previous, "syscall")
                }
            }
            vector => {
                let i = previous.unwrap_or_else(|| fail("R03_SUPERVISOR_FAULT"));
                emit("r03_user_fault",format_args!(",\"slot\":{},\"pid\":{},\"vector\":{},\"error\":{},\"address\":{},\"rip\":{},\"cs\":{},\"root\":{}",i,self.tasks[i].pid,vector,f.error,address,f.rip,f.cs,root));
                if i == self.driver_slot() && self.case == 6 && self.driver().restarts() == 0 && vector == 6 {
                    self.finish(i, true, "DRIVER_INJECTED_FAULT");
                    self.restart();
                } else if nic_retire() && !nic_dma_retire() && i == 8 && vector == 6 && f.error == 0 {
                    #[cfg(phikernel_secondary_stage)]
                    self.retire_secondary_execution(true);
                    #[cfg(not(phikernel_secondary_stage))]
                    fail("R04_SECONDARY_EXEC_CASE");
                } else if i == 6 && vector == 13 && f.error == 0 {
                    self.finish(i, true, "PCI_IO_DENIED");
                } else if i == 3 && vector == 14 && f.error == 4 && address == p::MMIO {
                    self.probe_done = true;
                    self.finish(i, true, "MMIO_DENIED");
                } else {
                    self.finish(i, true, "UNEXPECTED_USER_FAULT");
                    fail("R03_USER_PROGRAM_FAILURE");
                }
                self.dispatch(previous, "fault")
            }
        }
    }
    fn collect_dma_fault(&mut self) -> bool {
        if let Some((sid, at, reason)) = self.iommu.fault() {
            #[cfg(phikernel_secondary_stage)]
            if nic_dma_retire() && sid == 48 {
                if !self.secondary_fault_armed || self.secondary_closed
                    || !self.secondary.as_ref().is_some_and(|n| n.live && n.generation == 1)
                    || at != self.device_forbidden() || reason == 0 || !self.device.canary_ok()
                { fail("R04_UNEXPECTED_SECONDARY_DMA_FAULT"); }
                emit("r04_nic_dma_fault", format_args!(
                    ",\"sid\":{},\"iova\":{},\"reason\":{},\"canary_preserved\":true", sid, at, reason));
                self.retire_secondary_execution(true);
                let drained = self.iommu.drain_retired_fault((sid, at, reason));
                if !self.device.canary_ok() { fail("R04_SECONDARY_DMA_CANARY"); }
                emit("r04_nic_dma_drain", format_args!(
                    ",\"sid\":48,\"generation\":1,\"records\":{},\"canary_preserved\":true", drained));
                self.check_storage_peer(1);
                if nic_restart() {
                    if self.secondary_fence.is_some() || self.iommu.fault().is_some() {
                        fail("R04_SECONDARY_DMA_RESTART_DRAIN");
                    }
                    self.secondary_fence = Some(irq_routes::RestartFence::new(self.scheduler.ticks));
                }
                return true;
            }
            emit(
                "r03_dma_fault",
                format_args!(
                    ",\"sid\":{},\"iova\":{},\"reason\":{},\"canary_preserved\":{}",
                    sid,
                    at,
                    reason,
                    self.device.canary_ok()
                ),
            );
            if sid != BDF
                || at != self.device_forbidden()
                || !self.device.canary_ok()
                || self.case != 7
                || self.driver().restarts() != 0
            {
                fail("R03_UNEXPECTED_DMA_FAULT");
            }
            let route = self.primary_irq.unwrap_or_else(|| fail("R03_IRQ_ROUTE_INACTIVE"));
            if route.requester != sid || route.generation != self.device.generation {
                fail("R03_DRIVER_SLOT_IDENTITY");
            }
            let slot = self.active_driver_slot(route);
            self.finish(slot, true, "DMA_FAULT");
            let drained = self.iommu.drain_retired_fault((sid, at, reason));
            if !self.device.canary_ok() {
                fail("R03_DMA_CANARY_AFTER_RETIREMENT");
            }
            emit("r03_dma_fault_drain", format_args!(
                ",\"sid\":{},\"generation\":{},\"records\":{},\"canary_preserved\":true",
                sid, self.device.generation, drained
            ));
            self.restart();
            true
        } else {
            false
        }
    }
    fn wake_services(&mut self) {
        for i in 0..COUNT {
            if let Wait::NicRecovery(deadline) = self.tasks[i].wait {
                if !nic_restart() || i != 2 || self.scheduler.states[i] != State::Blocked {
                    fail("R04_SECONDARY_WAIT_IDENTITY");
                }
                if self.secondary_recovered || self.scheduler.ticks >= deadline {
                    let ready = self.secondary_recovered && self.scheduler.ticks < deadline;
                    self.tasks[i].wait = Wait::None;
                    self.tasks[i].frame.set_ax(if ready { 0 } else { p::TIMED_OUT as u64 });
                    self.scheduler.ready(i).unwrap();
                    emit("r03_wake",format_args!(
                        ",\"slot\":2,\"kind\":\"{}\",\"tick\":{}",
                        if ready { "NIC_RECOVERY" } else { "NIC_RECOVERY_TIMEOUT" },self.scheduler.ticks));
                }
            }
            if let Wait::Irq(deadline) = self.tasks[i].wait {
                if (network() || (dual_execute() && i == 8))
                    && deadline != 0
                    && self.scheduler.ticks >= deadline
                    && self.scheduler.states[i] == State::Blocked
                {
                    self.tasks[i].wait = Wait::None;
                    self.tasks[i].frame.set_ax(p::TIMED_OUT as u64);
                    self.scheduler.ready(i).unwrap();
                    emit(
                        "r03_syscall_denied",
                        format_args!(",\"slot\":{},\"number\":5,\"result\":-110", i),
                    );
                    emit(
                        "r03_wake",
                        format_args!(
                            ",\"slot\":{},\"kind\":\"IRQ_TIMEOUT\",\"tick\":{}",
                            i, self.scheduler.ticks
                        ),
                    );
                }
            }
            if self.tasks[i].wait == Wait::Installer && self.installer_ready {
                self.tasks[i].wait = Wait::None;
                self.tasks[i].frame.set_ax(1);
                self.scheduler.ready(i).unwrap();
            }
            if self.tasks[i].wait == Wait::Client && self.client_done {
                self.tasks[i].wait = Wait::None;
                self.tasks[i].frame.set_ax(1);
                self.scheduler.ready(i).unwrap();
            }
            if let Wait::Service(name) = self.tasks[i].wait {
                let result = self.lookup(i, name);
                if result != p::AGAIN {
                    self.tasks[i].wait = Wait::None;
                    self.tasks[i].frame.set_ax(result as u64);
                    self.scheduler.ready(i).unwrap();
                }
            }
        }
    }
    fn syscall(&mut self, i: usize) -> bool {
        let f = self.tasks[i].frame;
        let a = f.arg0();
        let b = f.arg1();
        let c = f.arg2();
        let result: i64;
        match f.ax() {
            p::EXIT => {
                if a != 0 {
                    emit(
                        "r03_user_exit_failure",
                        format_args!(",\"slot\":{},\"code\":{}", i, a),
                    );
                    fail("R03_USER_EXIT_FAILED");
                }
                self.finish(i, false, "EXIT");
                return false;
            }
            p::YIELD => {
                self.tasks[i].frame.set_ax(0);
                self.scheduler.ready(i).unwrap();
                return false;
            }
            p::LOOKUP => {
                result = self.lookup(i, a);
                if result == p::AGAIN && b == 1 {
                    self.tasks[i].wait = Wait::Service(a);
                    self.scheduler.block(i).unwrap();
                    emit(
                        "r03_block",
                        format_args!(
                            ",\"slot\":{},\"kind\":\"SERVICE\",\"tick\":{}",
                            i, self.scheduler.ticks
                        ),
                    );
                    return false;
                }
            }
            p::DEVICE if dual_execute() && i == 8 => {
                if a == 0 || a != self.tasks[i].device_cap { result = p::BAD_HANDLE; }
                else if c != core::mem::size_of::<p::DeviceInfo>() as u64 { result = p::INVALID; }
                else {
                    let route = self.secondary_irq.unwrap_or_else(|| fail("R04_SECONDARY_IRQ"));
                    let nic = self.secondary.as_ref().unwrap_or_else(|| fail("R04_SECONDARY_MISSING"));
                    if self.active_driver_slot(route) != i || !nic.live { fail("R04_SECONDARY_DEVICE_IDENTITY"); }
                    let info = p::DeviceInfo { version: 3, device: 48, generation: route.generation,
                        common: p::MMIO, notify: p::MMIO+4096, isr: p::MMIO+8192,
                        configuration: p::MMIO+12288, notify_multiplier: nic.multiplier as u64,
                        dma: p::DMA, iova: p::IOVA, dma_bytes: p::DMA_PAGES as u64*4096,
                        capability: a, forbidden_iova: if nic_dma_retire() && route.generation == 1 { self.device_forbidden() } else { 0 }, inject: 0 };
                    let bytes = unsafe { core::slice::from_raw_parts(&info as *const _ as *const u8, core::mem::size_of_val(&info)) };
                    result = self.memory.copy_to(&self.tasks[i].space, b, bytes).map_or(p::POINTER, |_| 0);
                }
            }
            p::DEVICE => {
                if a == 0 || a != self.tasks[i].device_cap {
                    result = p::BAD_HANDLE;
                } else if i != self.driver_slot() || !self.device.live
                    || !self.driver().active(self.tasks[i].pid, self.device.generation) {
                    result = p::PERMISSION;
                } else if c != core::mem::size_of::<p::DeviceInfo>() as u64 {
                    result = p::INVALID;
                } else {
                    let mut info = p::DeviceInfo {
                        common: p::MMIO,
                        notify: p::MMIO + 4096,
                        isr: p::MMIO + 8192,
                        configuration: p::MMIO + 12288,
                        version: 3,
                        device: BDF as u64,
                        generation: self.device.generation,
                        notify_multiplier: self.device.multiplier as u64,
                        dma: p::DMA,
                        iova: p::IOVA,
                        dma_bytes: p::DMA_PAGES as u64 * 4096,
                        capability: a,
                        forbidden_iova: 0,
                        inject: if self.driver().restarts() == 0 {
                            if self.case == 6 {
                                1
                            } else if self.case == 7 {
                                2
                            } else {
                                0
                            }
                        } else {
                            0
                        },
                    };
                    info.forbidden_iova = self.device_forbidden();
                    let bytes = unsafe {
                        core::slice::from_raw_parts(
                            &info as *const _ as *const u8,
                            core::mem::size_of_val(&info),
                        )
                    };
                    result = self
                        .memory
                        .copy_to(&self.tasks[i].space, b, bytes)
                        .map_or(p::POINTER, |_| 0);
                }
            }
            p::IRQ_WAIT if dual_execute() && i == 8 => {
                let route = self.secondary_irq.unwrap_or_else(|| fail("R04_SECONDARY_IRQ"));
                if a == 0 || a != self.tasks[i].device_cap { result = p::BAD_HANDLE; }
                else if self.active_driver_slot(route) != i { result = p::PERMISSION; }
                else if b == 0 || b > self.scheduler.ticks.saturating_add(1000) { result = p::INVALID; }
                else if b <= self.scheduler.ticks { result = p::TIMED_OUT; }
                else if self.irq_routes.take(route).unwrap_or_else(|_| fail("R04_SECONDARY_IRQ")) { result = 0; }
                else {
                    self.tasks[i].wait = Wait::Irq(b);
                    self.scheduler.block(i).unwrap();
                    emit("r03_block",format_args!(",\"slot\":8,\"kind\":\"IRQ\",\"tick\":{}",self.scheduler.ticks));
                    return false;
                }
            }
            p::IRQ_WAIT => {
                if a == 0 || a != self.tasks[i].device_cap {
                    result = p::BAD_HANDLE;
                } else if i != self.driver_slot() || !self.device.live
                    || !self.driver().active(self.tasks[i].pid, self.device.generation) {
                    result = p::PERMISSION;
                } else if network() && b != 0 && b > self.scheduler.ticks.saturating_add(1000) {
                    result = p::INVALID;
                } else if network() && b != 0 && b <= self.scheduler.ticks {
                    result = p::TIMED_OUT;
                } else if self.irq_routes.take(
                    self.primary_irq.unwrap_or_else(|| fail("R03_IRQ_ROUTE_INACTIVE")),
                ).unwrap_or_else(|_| fail("R03_IRQ_ROUTE_IDENTITY")) {
                    result = 0;
                } else {
                    self.tasks[i].wait = Wait::Irq(if network() { b } else { 0 });
                    self.scheduler.block(i).unwrap();
                    emit(
                        "r03_block",
                        format_args!(
                            ",\"slot\":{},\"kind\":\"IRQ\",\"tick\":{}",
                            i, self.scheduler.ticks
                        ),
                    );
                    return false;
                }
            }
            p::RECEIVE => {
                if b != core::mem::size_of::<p::Envelope>() as u64
                    || self
                        .memory
                        .validate(&self.tasks[i].space, a, b as usize, true)
                        .is_err()
                {
                    result = p::POINTER;
                } else if i == 1 && self.pending_exit.iter().any(|&pid| pid != 0) {
                    let n = self.pending_exit.iter().position(|&pid| pid != 0).unwrap();
                    let mut e = p::Envelope::EMPTY;
                    e.message.operation = p::PEER_EXIT;
                    e.message.argument[0] = self.pending_exit[n];
                    self.pending_exit[n] = 0;
                    self.copy_envelope(i, a, &e);
                    result = 0;
                } else if self.tasks[i].messages != 0 {
                    let envelope = self.pop(i);
                    self.copy_envelope(i, a, &envelope);
                    result = 0;
                } else {
                    self.tasks[i].wait = Wait::Receive(a);
                    self.scheduler.block(i).unwrap();
                    emit(
                        "r03_block",
                        format_args!(
                            ",\"slot\":{},\"kind\":\"IPC\",\"tick\":{}",
                            i, self.scheduler.ticks
                        ),
                    );
                    return false;
                }
            }
            p::SEND => result = self.send(i, a, b, c),
            p::INFO => {
                if a == 23 && self.installer && !self.installer_ready {
                    self.tasks[i].wait = Wait::Installer;
                    self.scheduler.block(i).unwrap();
                    return false;
                }
                if a == 15 && !self.client_done {
                    self.tasks[i].wait = Wait::Client;
                    self.scheduler.block(i).unwrap();
                    return false;
                }
                result = match a {
                    15 => self.client_done as i64,
                    19 => super::boot_context::present() as i64,
                    20 => super::boot_context::epoch() as i64,
                    21 => self.installer_ready as i64,
                    22 => self.installer as i64,
                    23 => self.installer_ready as i64,
                    24 if dual_execute() && i == 8 => dual_exchange() as i64,
                    25 => (dual_service() && matches!(i, 2 | 8 | 9)) as i64,
                    27 => if nic_retire() && !nic_restart() && matches!(i, 2 | 8 | 9) { if self.secondary_closed { 2 } else { 1 } } else { 0 },
                    28 => if nic_restart() && matches!(i, 2 | 8 | 9) { if self.secondary_recovered { 2 } else { 1 } } else { 0 },
                    26 => if dual_service() && i == 0 && matches!(self.case, 6 | 7) {
                        if self.secondary_service_ready { 2 } else { 1 }
                    } else { 0 },
                    16 => self.app_reports as i64,
                    17 => {
                        let mut ticket = [0; 192];
                        if c != 192
                            || io::boot_file(b"opt/phikernel/rollback-ticket", &mut ticket)
                                != Some(192)
                        {
                            p::INVALID
                        } else {
                            self.memory
                                .copy_to(&self.tasks[i].space, b, &ticket)
                                .map_or(p::POINTER, |_| 0)
                        }
                    }
                    0 => self.case as i64,
                    1 => self.cookie as i64,
                    2 => self.tasks[i].pid as i64,
                    3 => self.tasks[i].uid as i64,
                    4 => self.device.generation as i64,
                    5 => self.driver().ready() as i64,
                    6 if dual_service() && i == 8 => 109,
                    6 => self.tasks[1].pid as i64,
                    7 => self.tasks[0].pid as i64,
                    8 => self.fs_ready as i64,
                    9 => self.client_done as i64,
                    10 => self.fs_readonly as i64,
                    13 => self.tasks.iter().enumerate().any(|(n, t)| {
                        t.pid == b
                            && matches!(
                                self.scheduler.states[n],
                                State::Running | State::Runnable | State::Blocked
                            )
                    }) as i64,
                    14 => {
                        if c < 64 {
                            p::INVALID
                        } else {
                            let value = io::boot_setting(b"opt/phikernel/user-data")
                                .unwrap_or_else(|| fail("R03_USER_DATA_REQUIRED"));
                            self.memory
                                .copy_to(&self.tasks[i].space, b, value.as_slice())
                                .map_or(p::POINTER, |_| value.as_slice().len() as i64)
                        }
                    }
                    _ => p::UNSUPPORTED,
                };
            }
            p::REPORT => {
                emit("r03_user_report",format_args!(",\"slot\":{},\"pid\":{},\"code\":{},\"a\":{},\"b\":{},\"cs\":27,\"root\":{},\"tick\":{}",i,self.tasks[i].pid,a,b,c,self.tasks[i].space.root,self.scheduler.ticks));
                self.tasks[i].reports += 1;
                #[cfg(phikernel_secondary_stage)]
                if dual_service() && matches!(self.case, 6 | 7) && i == 0 && a == 0x3f0 {
                    if b != 1 || c != self.case - 5 { fail("R04_PRIMARY_FAULT_IDENTITY"); }
                    self.check_live_peer(0);
                }
                if i == self.driver_slot() && ((a == 0x302 && !network()) || (a == 0x402 && network())) {
                    let pid = self.tasks[i].pid;
                    self.driver_mut().mark_ready(pid, b)
                        .unwrap_or_else(|_| fail("R03_DRIVER_LIFECYCLE_READY"));
                }
                if dual_execute() && i == 8 && a == 0x402 {
                    let pid = self.tasks[i].pid;
                    self.drivers.get_mut(48).unwrap().mark_ready(pid, b)
                        .unwrap_or_else(|_| fail("R04_SECONDARY_READY"));
                    if nic_restart() && b == 2 {
                        let mut m = p::Message::EMPTY;
                        m.operation = p::TEST_NIC_RECOVERED;
                        self.deliver(9, p::Envelope { message: m, ..p::Envelope::EMPTY })
                            .unwrap_or_else(|_| fail("R04_SECONDARY_RECOVERY_NOTICE"));
                    }
                }
                if dual_execute() && i == 8 && a == 0x4e0 {
                    if b != self.cookie as u64 || c != 60 || self.secondary_tx_done
                        || !self.drivers.get(48).unwrap().ready()
                    { fail("R04_SECONDARY_TX_REPORT"); }
                    self.secondary_tx_done = true;
                }
                if dual_exchange() && i == 8 && a == 0x4e1 {
                    if !self.secondary_tx_done || self.secondary_rx_challenge.is_some() {
                        fail("R04_SECONDARY_RX_ORDER");
                    }
                    self.secondary_rx_challenge = Some([b, c]);
                }
                if dual_exchange() && i == 8 && a == 0x4e2 {
                    if self.secondary_rx_challenge != Some([b, c]) || self.secondary_exchange_done {
                        fail("R04_SECONDARY_ECHO_ORDER");
                    }
                    self.secondary_exchange_done = true;
                }
                if dual_service() && i == 9 && a == 0x420 {
                    if self.secondary_service_ready || b != 1 || c != 0 { fail("R04_SERVICE_READY"); }
                    self.secondary_service_ready = true;
                }
                if dual_service() && i == 2 && a == 0x4e3 {
                    if !self.secondary_service_ready || self.secondary_tx_done || b != 48 || c != 48 {
                        fail("R04_SERVICE_CLIENT_RESULT");
                    }
                    self.secondary_tx_done = true;
                    if nic_retire() && !nic_restart() {
                        let mut m = p::Message::EMPTY;
                        m.operation = p::TEST_NIC_FAULT;
                        m.argument[0] = if nic_dma_retire() { 2 } else { 1 };
                        self.deliver(8, p::Envelope { message: m, ..p::Envelope::EMPTY })
                            .unwrap_or_else(|_| fail("R04_NIC_FAULT_NOTICE"));
                    }
                }
                if nic_restart() && i == 2 && a == 0x4e4 {
                    if b != 1 || c != 0 || !self.secondary_service_ready || self.secondary_fault_armed || self.secondary_tx_done
                        || !self.fs_ready || self.secondary_closed || self.secondary_recovered
                    { fail("R04_SECONDARY_RESTART_REQUEST"); }
                    let mut m = p::Message::EMPTY;
                    m.operation = p::TEST_NIC_FAULT;
                    m.argument[0] = if nic_dma_retire() { 2 } else { 1 };
                    self.deliver(8, p::Envelope { message: m, ..p::Envelope::EMPTY })
                        .unwrap_or_else(|_| fail("R04_NIC_FAULT_NOTICE"));
                    // Request and block atomically. Yield-loop iteration count
                    // is not elapsed APIC time and can expire in a single tick.
                    let deadline = self.scheduler.ticks.checked_add(128)
                        .unwrap_or_else(|| fail("R04_SECONDARY_WAIT_CLOCK"));
                    self.tasks[i].wait = Wait::NicRecovery(deadline);
                    self.scheduler.block(i).unwrap();
                    emit("r03_block",format_args!(
                        ",\"slot\":2,\"kind\":\"NIC_RECOVERY\",\"tick\":{}",self.scheduler.ticks));
                    return false;
                }
                if nic_restart() && i == 9 && a == 0x4e5 {
                    if b != 2 || c != 1 || self.secondary_recovered || self.secondary_closed
                        || !self.secondary.as_ref().is_some_and(|n| n.live && n.generation == 2)
                        || !self.drivers.get(48).is_ok_and(|l| l.ready() && l.restarts() == 1 && l.faults() == 1)
                    { fail("R04_SECONDARY_RECOVERY_REPORT"); }
                    self.secondary_recovered = true;
                }
                #[cfg(phikernel_secondary_stage)]
                if nic_retire() && i == 8 && a == 0x4f0 {
                    if b != 1 || c != (if nic_dma_retire() { 2 } else { 1 }) || self.secondary_fault_armed {
                        fail("R04_NIC_FAULT_IDENTITY");
                    }
                    self.check_storage_peer(0);
                    self.secondary_fault_armed = true;
                }
                if dual_service() && i == 9 && a == 0x426 {
                    if !self.secondary_tx_done || b != 102 || c < 384 || self.secondary_service_clean {
                        fail("R04_SERVICE_CLEANUP");
                    }
                    self.secondary_service_clean = true;
                }
                if network() && a == 0x420 && i == 1 {
                    self.fs_ready = true;
                }
                if network() && a == 0x425 && i == 1 && b == self.tasks[2].pid {
                    if c == 0 {
                        fail("NETWORK_NO_HANDLE_RECLAMATION");
                    }
                    self.fs_cleanup = true;
                }
                if network() && a == 0x430 && i == 2 {
                    self.client_done = true;
                }
                if a == 0x320 && i == 1 {
                    self.fs_ready = true;
                    self.fs_readonly = c != 0;
                }
                if a == 0x325 && i == 1 && b == self.tasks[2].pid {
                    if c == 0 {
                        fail("R03_NO_HANDLE_RECLAMATION");
                    }
                    self.fs_cleanup = true;
                }
                if a == 0x3c0 && i == 1 && self.case == 3 {
                    emit("r03_power_cut",format_args!(",\"generation\":{},\"data_bytes\":{},\"commit_written\":false,\"authority_restored\":false",b,c));
                    arch::stop_timer();
                    io::exit(0x10);
                }
                if a == 0x32f && i == 1 && self.case == 5 {
                    fail("R03_FILESYSTEM_CORRUPTION_REJECTED");
                }
                if a == 0x330 && i == 2 {
                    self.client_done = true;
                }
                if a == 0x311 && i == 4 {
                    self.compute_done = true;
                }
                if a == 0x350 {
                    if i != 5 || b != self.tasks[i].epoch {
                        fail("R03_APPLICATION_EPOCH");
                    }
                    self.app_reports += 1;
                }
                if i == 7 && a == 0x360 {
                    self.installer_ready = true;
                }
                if i == 7 && a == 0x363 {
                    self.installer_done = true;
                }
                if i == 7 && a == 0x362 && b == 2 && self.install_cut {
                    emit("kernel_install_cut",format_args!(",\"committed_parts\":2,\"manifest_published\":false,\"authority_restored\":false"));
                    arch::stop_timer();
                    io::exit(0x10);
                }
                self.wake_services();
                if a == 0xfee || a == 0xfff || a == 0xf01 {
                    fail("R03_USER_ASSERTION");
                }
                result = 0;
            }
            p::VERIFY_IMAGE | p::AUTHORIZE_UPDATE => {
                result = self.image_operation(i, a, b, f.ax() == p::AUTHORIZE_UPDATE)
            }
            p::BOOT_SOURCE => result = self.boot_source(i, a, b),
            p::READ_TICKS => result = self.scheduler.ticks as i64,
            _ => result = p::UNSUPPORTED,
        }
        if result < 0 && !matches!(result, p::AGAIN) {
            emit(
                "r03_syscall_denied",
                format_args!(
                    ",\"slot\":{},\"number\":{},\"result\":{}",
                    i,
                    f.ax(),
                    result
                ),
            );
        }
        self.tasks[i].frame.set_ax(result as u64);
        true
    }
    fn boot_source(&mut self, i: usize, address: u64, length: u64) -> i64 {
        if self.tasks[i].rights & signed::BOOT_INSTALL == 0
            || i != 7
            || !self.installer
            || super::boot_context::readonly()
        {
            return p::PERMISSION;
        }
        if length != core::mem::size_of::<p::BootSourceRequest>() as u64 {
            return p::INVALID;
        }
        let mut request = p::BootSourceRequest {
            file: 0,
            offset: 0,
            buffer: 0,
            length: 0,
        };
        let raw = unsafe {
            core::slice::from_raw_parts_mut(
                &mut request as *mut _ as *mut u8,
                core::mem::size_of_val(&request),
            )
        };
        if self
            .memory
            .copy_from(&self.tasks[i].space, address, raw)
            .is_err()
        {
            return p::POINTER;
        }
        if request.length > 4096
            || request.offset > phikernel_native_r03::boot_contract::MAX_KERNEL_IMAGE as u64
        {
            return p::INVALID;
        }
        let name: &[u8] = match request.file {
            0 => b"opt/phikernel/kernel-candidate",
            1 => b"opt/phikernel/kernel-manifest",
            _ => return p::INVALID,
        };
        let maximum = if request.file == 0 {
            phikernel_native_r03::boot_contract::MAX_KERNEL_IMAGE
        } else {
            192
        };
        let mut bytes = [0; 4096];
        let Some((total, n)) = io::boot_file_range(
            name,
            request.offset as usize,
            &mut bytes[..request.length as usize],
            maximum,
        ) else {
            return p::INVALID;
        };
        if request.length == 0 {
            if request.buffer != 0 || request.offset != 0 {
                return p::INVALID;
            }
            return total as i64;
        }
        self.memory
            .copy_to(&self.tasks[i].space, request.buffer, &bytes[..n])
            .map_or(p::POINTER, |_| n as i64)
    }
    fn image_operation(&mut self, i: usize, address: u64, length: u64, activate: bool) -> i64 {
        if activate && super::boot_context::readonly() {
            return p::PERMISSION;
        }
        if activate && self.tasks[i].rights & signed::UPDATE == 0 {
            return p::PERMISSION;
        }
        if activate && crate::MODE == "r03-recovery" && !matches!(self.case, 10 | 11 | 12) {
            return p::PERMISSION;
        }
        if length != core::mem::size_of::<p::ImageRequest>() as u64 {
            return p::INVALID;
        }
        let mut request = p::ImageRequest {
            manifest: 0,
            image: 0,
            length: 0,
            ticket: 0,
            action: 0,
        };
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(
                &mut request as *mut _ as *mut u8,
                core::mem::size_of_val(&request),
            )
        };
        if self
            .memory
            .copy_from(&self.tasks[i].space, address, bytes)
            .is_err()
        {
            return p::POINTER;
        }
        if request.length == 0
            || request.length > 65536
            || (!activate && request.action != 0)
            || (activate && !matches!(request.action, 1 | 2))
        {
            return p::INVALID;
        }
        let mut raw = [0; 192];
        if self
            .memory
            .copy_from(&self.tasks[i].space, request.manifest, &mut raw)
            .is_err()
        {
            return p::POINTER;
        }
        if activate && crate::MODE == "r03-recovery" && request.action != 2 {
            return p::PERMISSION;
        }
        let image = unsafe {
            core::slice::from_raw_parts_mut(
                core::ptr::addr_of_mut!(UPDATE_IMAGE).cast::<u8>(),
                request.length as usize,
            )
        };
        if self
            .memory
            .copy_from(&self.tasks[i].space, request.image, image)
            .is_err()
        {
            return p::POINTER;
        }
        let manifest = match signed::authenticate(&raw, image, &signed::DEVELOPMENT_ROOT) {
            Ok(m) => m,
            Err(e) => {
                emit(
                    "r03_image_reject",
                    format_args!(
                        ",\"actor\":{},\"reason\":\"{:?}\",\"activated\":false",
                        self.tasks[i].pid, e
                    ),
                );
                return -129;
            }
        };
        if manifest.identity != signed::application_channel()
            || manifest.kind != signed::USER_IMAGE
            || manifest.uid != self.tasks[i].uid
            || manifest.rights != signed::FS_READ
        {
            return p::PERMISSION;
        }
        let Some(tpm) = self.tpm.as_mut() else {
            return p::UNSUPPORTED;
        };
        let floor = tpm.floor;
        let usage = tpm.usage;
        let rollback = request.action == 2;
        if manifest.epoch > floor && floor.checked_add(1) != Some(manifest.epoch) {
            return p::PERMISSION;
        }
        if manifest.epoch < floor && !rollback {
            emit("r03_image_reject",format_args!(",\"actor\":{},\"reason\":\"ROLLBACK_FLOOR\",\"epoch\":{},\"floor\":{},\"activated\":false",self.tasks[i].pid,manifest.epoch,floor));
            return p::PERMISSION;
        }
        if phikernel_native_r03::elf::inspect(image).is_err() {
            return p::INVALID;
        }
        if !activate {
            return manifest.epoch as i64;
        }
        if self.applications >= 4
            || !matches!(
                self.scheduler.states[5],
                State::Empty | State::Terminated | State::Faulted
            )
        {
            return p::EXHAUSTED;
        }
        if rollback {
            if !self.fs_readonly {
                return p::PERMISSION;
            }
            let mut ticket = [0; 192];
            if self
                .memory
                .copy_from(&self.tasks[i].space, request.ticket, &mut ticket)
                .is_err()
            {
                return p::POINTER;
            }
            let text = io::boot_nonce().unwrap();
            let mut nonce = [0u8; 16];
            for n in 0..16 {
                nonce[n] =
                    u8::from_str_radix(core::str::from_utf8(&text[n * 2..n * 2 + 2]).unwrap(), 16)
                        .unwrap();
            }
            let decision = match signed::authorize_rollback(
                &ticket,
                &signed::DEVELOPMENT_ROOT,
                floor,
                usage,
                &nonce,
            ) {
                Ok(d) => d,
                Err(e) => {
                    emit(
                        "r03_rollback_reject",
                        format_args!(
                            ",\"reason\":\"{:?}\",\"floor\":{},\"usage\":{},\"activated\":false",
                            e, floor, usage
                        ),
                    );
                    return p::PERMISSION;
                }
            };
            if decision.epoch != manifest.epoch || decision.digest != manifest.digest {
                return p::PERMISSION;
            }
            tpm.consume()
                .unwrap_or_else(|_| fail("R03_ROLLBACK_COUNTER_WRITE"));
        } else if manifest.epoch > floor {
            tpm.advance(manifest.epoch)
                .unwrap_or_else(|_| fail("R03_UPDATE_COUNTER_WRITE"));
        }
        self.retired_cpu += self.scheduler.cpu[5];
        self.scheduler.cpu[5] = 0;
        self.scheduler.blocked[5] = 0;
        self.scheduler.states[5] = State::Empty;
        self.applications += 1;
        let pid = 20000 + self.applications;
        let space = match self.memory.create(pid, image) {
            Ok(s) => s,
            Err(_) => return p::EXHAUSTED,
        };
        let frame = arch::Frame {
            rip: space.entry,
            cs: arch::USER_CS,
            ss: arch::USER_SS,
            rsp: p::STACK_TOP - 8,
            flags: 0x202,
            ..arch::Frame::EMPTY
        };
        self.tasks[5] = Task {
            space,
            frame,
            fx: arch::default_fx(),
            pid,
            uid: manifest.uid,
            rights: manifest.rights,
            epoch: manifest.epoch,
            ..Task::EMPTY
        };
        self.scheduler.admit(5).unwrap();
        emit("r03_image_activate",format_args!(",\"pid\":{},\"root\":{},\"entry\":{},\"epoch\":{},\"floor\":{},\"uid\":{},\"rights\":{},\"image_sha256\":\"{}\",\"signature_verified\":true,\"rollback_authorized\":{},\"key_scope\":\"PUBLIC_DEVELOPMENT_TEST_ROOT\"",pid,space.root,space.entry,manifest.epoch,self.tpm.as_ref().unwrap().floor,manifest.uid,manifest.rights,Hex(manifest.digest),rollback));
        pid as i64
    }
    fn device_forbidden(&self) -> u64 {
        super::device::forbidden_address()
    }
    fn route_right(target: usize) -> u64 {
        if dual_service() && target == 8 { return signed::RAW_NETWORK; }
        if dual_service() && target == 9 { return signed::NETWORK; }
        match (network(), target) {
            (true, 0) => signed::RAW_NETWORK,
            (true, _) => signed::NETWORK,
            (false, 0) => signed::BLOCK,
            (false, _) => signed::FS_READ,
        }
    }
    fn lookup(&self, i: usize, name: u64) -> i64 {
        if dual_execute() && i == 8 {
            return if name == 0 { self.tasks[i].device_cap as i64 } else { p::PERMISSION };
        }
        if dual_service() && (name == 8 || name == 9 || i == 9) {
            if name == 8 && i == 9 && self.tasks[i].rights & signed::RAW_NETWORK != 0 {
                return if nic_retire() && self.secondary_closed && !nic_restart() { p::IO_ERROR }
                    else if self.drivers.get(48).is_ok_and(|l| l.ready()) { self.route(i, 8) as i64 } else { p::AGAIN };
            }
            if name == 9 && i == 2 && self.tasks[i].rights & signed::NETWORK != 0 {
                return if self.secondary_service_ready { self.route(i, 9) as i64 } else { p::AGAIN };
            }
            return p::PERMISSION;
        }
        if name == 0 {
            if i == 0 {
                return self.tasks[i].device_cap as i64;
            }
            let required = Self::route_right(0);
            if self.tasks[i].rights & required == 0 {
                return p::PERMISSION;
            }
            if !self.driver().ready() {
                return p::AGAIN;
            }
            return self.route(i, 0) as i64;
        }
        if name == 1 {
            let required = Self::route_right(1);
            if self.tasks[i].rights & required == 0 {
                return p::PERMISSION;
            }
            if !self.fs_ready {
                return p::AGAIN;
            }
            return self.route(i, 1) as i64;
        }
        p::NOT_FOUND
    }
    fn route(&self, actor: usize, target: usize) -> u64 {
        ((self.cookie as u64
            + self.tasks[actor].pid * 1024
            + if target == 0 {
                self.device.generation
            } else if target == 8 && nic_restart() {
                self.secondary.as_ref().map_or(0, |n| n.generation)
            } else {
                1
            })
            << 8)
            | target as u64
    }
    fn pop(&mut self, i: usize) -> p::Envelope {
        let first = self.tasks[i].mailbox[0];
        for n in 1..self.tasks[i].messages {
            self.tasks[i].mailbox[n - 1] = self.tasks[i].mailbox[n];
        }
        self.tasks[i].messages -= 1;
        self.tasks[i].mailbox[self.tasks[i].messages] = p::Envelope::EMPTY;
        first
    }
    fn copy_envelope(&self, i: usize, address: u64, envelope: &p::Envelope) {
        let bytes = unsafe {
            core::slice::from_raw_parts(
                envelope as *const _ as *const u8,
                core::mem::size_of_val(envelope),
            )
        };
        self.memory
            .copy_to(&self.tasks[i].space, address, bytes)
            .unwrap_or_else(|_| fail("R03_PENDING_USER_BUFFER"));
    }
    fn deliver(&mut self, target: usize, envelope: p::Envelope) -> Result<(), i64> {
        if let Wait::Receive(address) = self.tasks[target].wait {
            self.copy_envelope(target, address, &envelope);
            self.tasks[target].wait = Wait::None;
            self.tasks[target].frame.set_ax(0);
            self.scheduler.ready(target).unwrap();
            emit(
                "r03_wake",
                format_args!(
                    ",\"slot\":{},\"kind\":\"IPC\",\"tick\":{}",
                    target, self.scheduler.ticks
                ),
            );
        } else {
            let t = &mut self.tasks[target];
            if t.messages >= 4 {
                return Err(p::AGAIN);
            }
            t.mailbox[t.messages] = envelope;
            t.messages += 1;
        }
        Ok(())
    }
    fn send(&mut self, i: usize, token: u64, address: u64, length: u64) -> i64 {
        if length != core::mem::size_of::<p::Message>() as u64 {
            return p::INVALID;
        }
        let mut message = p::Message::EMPTY;
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(
                &mut message as *mut _ as *mut u8,
                core::mem::size_of_val(&message),
            )
        };
        if self
            .memory
            .copy_from(&self.tasks[i].space, address, bytes)
            .is_err()
        {
            return p::POINTER;
        }
        if !message.valid() {
            return p::INVALID;
        }
        let response = message.operation & (1 << 63) != 0;
        if response {
            let n = (token & 255) as usize;
            if n < 128 || n >= 160 {
                return p::BAD_HANDLE;
            }
            let index = n - 128;
            let r = self.replies[index];
            if !r.live
                || r.owner != self.tasks[i].pid
                || r.generation as u64 != token >> 8
                || self.scheduler.ticks >= r.expires
                || message.id != r.id
                || message.operation != r.operation | (1 << 63)
            {
                return p::BAD_HANDLE;
            }
            let envelope = p::Envelope {
                sender: self.tasks[i].pid,
                uid: self.tasks[i].uid,
                rights: self.tasks[i].rights,
                message,
                ..p::Envelope::EMPTY
            };
            if self.deliver(r.target, envelope).is_err() {
                return p::AGAIN;
            }
            self.replies[index].live = false;
            return 0;
        }
        let target = (token & 255) as usize;
        if target > 1 && !(dual_service() && matches!(target, 8 | 9)) {
            return p::BAD_HANDLE;
        }
        if token != self.route(i, target) { return p::BAD_HANDLE; }
        if dual_service() && ((target == 8 && i != 9) || (target == 9 && i != 2)
            || (matches!(i, 8 | 9) && target != 8)) { return p::PERMISSION; }
        if self.tasks[i].rights & Self::route_right(target) == 0 {
            return p::PERMISSION;
        }
        if !matches!(
            self.scheduler.states[target],
            State::Running | State::Runnable | State::Blocked
        ) {
            return p::IO_ERROR;
        }
        if self.tasks[target].messages >= 4 && !matches!(self.tasks[target].wait, Wait::Receive(_))
        {
            return p::AGAIN;
        }
        let Some(index) = self
            .replies
            .iter()
            .position(|r| !r.live && r.generation != u32::MAX)
        else {
            return p::EXHAUSTED;
        };
        let generation = self.replies[index].generation + 1;
        self.replies[index] = Reply {
            owner: self.tasks[target].pid,
            target: i,
            id: message.id,
            operation: message.operation,
            generation,
            live: true,
            expires: self.scheduler.ticks + 10000,
        };
        let reply = (generation as u64) << 8 | (index as u64 + 128);
        let envelope = p::Envelope {
            sender: self.tasks[i].pid,
            uid: self.tasks[i].uid,
            rights: self.tasks[i].rights,
            reply,
            message,
            ..p::Envelope::EMPTY
        };
        if self.deliver(target, envelope).is_err() {
            self.replies[index].live = false;
            return p::AGAIN;
        }
        emit(
            "r03_ipc",
            format_args!(
                ",\"sender\":{},\"receiver\":{},\"operation\":{},\"request\":{},\"tick\":{}",
                self.tasks[i].pid,
                self.tasks[target].pid,
                message.operation,
                message.id,
                self.scheduler.ticks
            ),
        );
        0
    }
    fn finish(&mut self, i: usize, fault: bool, reason: &str) {
        let pid = self.tasks[i].pid;
        if i == self.driver_slot() {
            let route = self.primary_irq.unwrap_or_else(|| fail("R03_IRQ_ROUTE_INACTIVE"));
            if self.active_driver_slot(route) != i || route.requester != BDF {
                fail("R03_DRIVER_SLOT_IDENTITY");
            }
            self.device.revoke(&mut self.memory, &mut self.iommu);
            let route = self.primary_irq.take()
                .unwrap_or_else(|| fail("R03_IRQ_ROUTE_INACTIVE"));
            if route.owner != pid || route.generation != self.device.generation {
                fail("R03_IRQ_ROUTE_IDENTITY");
            }
            self.irq_routes.retire(route)
                .unwrap_or_else(|_| fail("R03_IRQ_ROUTE_RETIRE"));
            self.driver_mut().retire(pid, route.generation, fault)
                .unwrap_or_else(|_| fail("R03_DRIVER_LIFECYCLE_RETIRE"));
            self.tasks[i].device_cap = 0;
        }
        self.scheduler
            .cancel(i, fault)
            .unwrap_or_else(|_| fail("R03_TERMINATION_STATE"));
        let pages = self.memory.release_owner(pid);
        self.tasks[i].space = Space::EMPTY;
        self.tasks[i].wait = Wait::None;
        self.tasks[i].messages = 0;
        self.tasks[i].mailbox = [p::Envelope::EMPTY; 4];
        self.tasks[i].fx = arch::Fx::ZERO;
        for index in 0..self.replies.len() {
            let r = self.replies[index];
            if r.live && (r.owner == pid || r.target == i) {
                self.replies[index].live = false;
                if r.owner == pid
                    && r.target != i
                    && matches!(
                        self.scheduler.states[r.target],
                        State::Running | State::Runnable | State::Blocked
                    )
                {
                    let mut m = p::Message::EMPTY;
                    m.id = r.id;
                    m.operation = r.operation | (1 << 63);
                    m.argument[0] = p::IO_ERROR as u64;
                    let e = p::Envelope {
                        message: m,
                        ..p::Envelope::EMPTY
                    };
                    let _ = self.deliver(r.target, e);
                }
            }
        }
        emit("r03_process_finish",format_args!(",\"slot\":{},\"pid\":{},\"state\":\"{}\",\"reason\":\"{}\",\"pages_reclaimed\":{},\"owner_pages\":{},\"cpu_ticks\":{},\"tick\":{}",i,pid,self.scheduler.states[i].name(),reason,pages,self.memory.owned(pid),self.scheduler.cpu[i],self.scheduler.ticks));
        if i >= 2 && i < 8
            && matches!(
                self.scheduler.states[1],
                State::Running | State::Runnable | State::Blocked
            )
        {
            let mut m = p::Message::EMPTY;
            m.operation = p::PEER_EXIT;
            m.argument[0] = pid;
            let e = p::Envelope {
                message: m,
                ..p::Envelope::EMPTY
            };
            if self.deliver(1, e).is_err() {
                let n = self
                    .pending_exit
                    .iter()
                    .position(|&value| value == 0)
                    .unwrap_or_else(|| fail("R03_EXIT_NOTICE_BOUND"));
                self.pending_exit[n] = pid;
            }
        }
        if dual_service() && i == 2 {
            let mut m = p::Message::EMPTY;
            m.operation = p::PEER_EXIT;
            m.argument[0] = pid;
            self.deliver(9, p::Envelope { message: m, ..p::Envelope::EMPTY })
                .unwrap_or_else(|_| fail("R04_SERVICE_EXIT_NOTICE"));
        }
        if self.current == Some(i) {
            self.current = None;
        }
    }
    #[cfg(phikernel_secondary_stage)]
    fn check_live_peer(&self, stage: u64) {
        if !dual_service() || !matches!(self.case, 6 | 7) { return; }
        let nic = self.secondary.as_ref().unwrap_or_else(|| fail("R04_SECONDARY_MISSING"));
        let route = self.secondary_irq.unwrap_or_else(|| fail("R04_SECONDARY_IRQ"));
        let frames = self.secondary_frames.as_ref().unwrap_or_else(|| fail("R04_SECONDARY_TABLE_MISSING"));
        let primary_live = stage != 1;
        if stage > 2 || !self.secondary_service_ready || self.secondary_tx_done
            || !nic.live || nic.generation != 1 || nic.dma != *frames
            || self.active_driver_slot(route) != 8 || route.requester != 48
            || !self.drivers.get(48).is_ok_and(|l| l.ready())
            || self.tasks[8].device_cap == 0 || self.tasks[9].device_cap != 0
            || self.tasks[9].pid != 109 || !matches!(self.scheduler.states[9], State::Running | State::Runnable | State::Blocked)
            || self.tasks[8].space.root == self.tasks[9].space.root
            || self.memory.owned(108) == 0 || self.memory.owned(109) == 0
            || self.memory.owned(901) != p::DMA_PAGES
            || !self.iommu.binding_matches(signed::DriverProfile::SecondaryNetwork, 1, frames)
            || self.device.live != primary_live || self.primary_irq.is_some() != primary_live
            || self.device.generation != if stage == 2 { 2 } else { 1 }
            || (if primary_live {
                self.memory.owned(900) != p::DMA_PAGES
                    || frames.iter().any(|page| self.device.dma.contains(page))
                    || !self.iommu.binding_matches(super::device::selected_profile(), self.device.generation, &self.device.dma)
            } else { self.memory.owned(900) != 0 || self.memory.owned(100) != 0 })
        { fail("R04_LIVE_PEER_DISTURBED"); }
        let mut identity = [0u8; p::DMA_PAGES * 8];
        for (i, frame) in frames.iter().enumerate() {
            identity[i*8..i*8+8].copy_from_slice(&frame.to_le_bytes());
        }
        emit("r04_live_peer", format_args!(
            ",\"stage\":{},\"primary_generation\":{},\"primary_live\":{},\"nic_pid\":108,\"nic_root\":{},\"nic_generation\":1,\"service_pid\":109,\"service_root\":{},\"nic_pages\":{},\"service_pages\":{},\"dma_pages\":32,\"dma_sha256\":\"{}\",\"irq_count\":{},\"binding_verified\":true",
            stage, self.device.generation, primary_live, self.tasks[8].space.root,
            self.tasks[9].space.root, self.memory.owned(108), self.memory.owned(109),
            Hex(hash(&identity)), self.secondary_irq_count));
    }
    fn restart(&mut self) {
        if !self.driver().can_restart() || !matches!(self.case, 6 | 7)
            || self.restart_fence.is_some() || self.device.live || self.primary_irq.is_some()
        {
            fail("R03_RESTART_NOT_AUTHORIZED");
        }
        #[cfg(phikernel_secondary_stage)]
        self.check_live_peer(1);
        self.restart_fence = Some(irq_routes::RestartFence::new(self.scheduler.ticks));
    }
    fn try_restart(&mut self) {
        let Some(fence) = self.restart_fence.as_mut() else { return; };
        let now = self.scheduler.ticks;
        let (pending, in_service) = arch::device_irq_state(65);
        let device_pending = self.device.retired_irq_pending();
        if !fence.ready(now, pending || device_pending, in_service)
            .unwrap_or_else(|_| fail("R03_IRQ_RETIREMENT_BOUND"))
        {
            return;
        }
        emit("r03_msix_quiet", format_args!(
            ",\"bdf\":{},\"generation\":{},\"tick\":{},\"pba_clear\":true,\"function_masked\":true",
            BDF, self.device.generation, now));
        emit("r03_irq_quiet", format_args!(
            ",\"vector\":65,\"generation\":{},\"start_tick\":{},\"tick\":{},\"quiet_ticks\":{},\"drained\":{},\"pending\":false,\"in_service\":false",
            self.device.generation, fence.start, now, fence.quiet_ticks(now), fence.drained));
        self.restart_fence = None;
        let slot = self.driver_slot();
        if self.tasks[slot].device_cap != 0 || self.memory.owned(self.tasks[slot].pid) != 0
            || self.tasks[slot].messages != 0 || self.tasks[slot].wait != Wait::None
        {
            fail("R03_DRIVER_SLOT_NOT_RETIRED");
        }
        self.driver_mut().authorize_restart()
            .unwrap_or_else(|_| fail("R03_DRIVER_LIFECYCLE_RESTART"));
        let retired = self.scheduler.recycle_faulted(slot)
            .unwrap_or_else(|_| fail("R03_DRIVER_SLOT_RECYCLE"));
        self.retired_cpu = self.retired_cpu.checked_add(retired)
            .unwrap_or_else(|| fail("R03_CPU_ACCOUNTING"));
        self.admit(slot);
        #[cfg(phikernel_secondary_stage)]
        self.check_secondary_tables(1);
        #[cfg(phikernel_secondary_stage)]
        self.check_live_peer(2);
        emit("r03_driver_restart",format_args!(",\"generation\":{},\"fresh_pid\":{},\"preauthorized_budget\":1,\"old_grants_restored\":false",self.device.generation,self.tasks[slot].pid));
    }
    #[cfg(phikernel_secondary_stage)]
    fn try_secondary_restart(&mut self) {
        let Some(fence) = self.secondary_fence.as_mut() else { return; };
        let now = self.scheduler.ticks;
        let (pending, in_service) = arch::device_irq_state(66);
        let nic = self.secondary.as_ref().unwrap_or_else(|| fail("R04_SECONDARY_MISSING"));
        if !fence.ready(now, pending || nic.retired_irq_pending(), in_service)
            .unwrap_or_else(|_| fail("R04_SECONDARY_FENCE_BOUND")) { return; }
        emit("r04_nic_quiet", format_args!(
            ",\"vector\":66,\"generation\":1,\"start_tick\":{},\"tick\":{},\"quiet_ticks\":{},\"drained\":{},\"pba_clear\":true,\"pending\":false,\"in_service\":false",
            fence.start,now,fence.quiet_ticks(now),fence.drained));
        self.secondary_fence = None;
        if !nic_restart() || !self.secondary_closed || !nic.dormant_secondary()
            || !self.iommu.secondary_absent() || self.iommu.fault().is_some()
            || self.tasks[8].pid != 108 || self.tasks[8].device_cap != 0
            || self.memory.owned(108) != 0 || self.memory.owned(901) != 0
            || self.tasks[8].messages != 0 || self.tasks[8].wait != Wait::None
            || self.secondary_irq.is_some() || self.secondary_frames.is_some() || self.secondary_stage.is_some()
            || !self.iommu.binding_matches(super::device::selected_profile(),1,&self.device.dma)
        { fail("R04_SECONDARY_RESTART_STATE"); }
        self.drivers.get_mut(48).unwrap().authorize_restart()
            .unwrap_or_else(|_| fail("R04_SECONDARY_RESTART_BUDGET"));
        let retired = self.scheduler.recycle_faulted(8).unwrap_or_else(|_| fail("R04_SECONDARY_RECYCLE"));
        self.retired_cpu = self.retired_cpu.checked_add(retired).unwrap_or_else(|| fail("R03_CPU_ACCOUNTING"));
        let warrant = signed::authenticate_driver(SECONDARY_MANIFEST, SECONDARY_DRIVER,
            &signed::DEVELOPMENT_ROOT,signed::DriverProfile::SecondaryNetwork)
            .unwrap_or_else(|_| fail("R04_SECONDARY_RESTART_SIGNATURE"));
        let space = self.memory.create(1108,SECONDARY_DRIVER).unwrap_or_else(|_| fail("R04_SECONDARY_RESTART_ELF"));
        if space.owner != 1108 || space.root == self.memory.root
            || self.tasks.iter().any(|task| task.space.root == space.root)
            || self.memory.validate(&space,space.entry,1,false).is_err()
            || self.memory.validate(&space,space.entry,1,true).is_ok()
            || (0..4).any(|i| self.memory.validate(&space,p::MMIO+i*4096,1,false).is_ok())
            || (0..p::DMA_PAGES).any(|i| self.memory.validate(&space,p::DMA+i as u64*4096,1,false).is_ok())
        { fail("R04_SECONDARY_RESTART_ISOLATION"); }
        self.secondary_stage = Some(space);
        self.secondary_frames = Some(self.iommu.prepare_secondary(&mut self.memory,nic,warrant));
        self.secondary_closed = false;
        self.activate_secondary(warrant);
        emit("r04_nic_restart", format_args!(
            ",\"generation\":2,\"fresh_pid\":1108,\"preauthorized_budget\":1,\"old_grants_restored\":false,\"primary_preserved\":true"));
    }
    fn complete(&mut self) -> ! {
        arch::stop_timer();
        if !self.fs_ready || self.irq_total == 0 || !self.device.canary_ok() {
            fail("R03_SERVICE_COMPLETION");
        }
        #[cfg(phikernel_secondary_stage)]
        self.retire_secondary_tables();
        #[cfg(phikernel_secondary_stage)]
        self.retire_secondary_execution(false);
        #[cfg(phikernel_secondary_stage)]
        if nic_retire() { self.check_storage_peer(2); }
        if dual_service() { self.finish(9, false, "OPERATOR_VM_TEARDOWN"); }
        for i in [0, 1] {
            if matches!(
                self.scheduler.states[i],
                State::Running | State::Runnable | State::Blocked
            ) {
                self.finish(i, false, "OPERATOR_VM_TEARDOWN");
            }
        }
        #[cfg(phikernel_secondary_stage)]
        if !dual_execute() { self.release_secondary_stage(); }
        if self.memory.allocated() != self.baseline
            || self.primary_irq.is_some() || self.secondary_irq.is_some() || !self.irq_routes.empty()
            || self.restart_fence.is_some() || self.secondary_fence.is_some() || !self.drivers.closed()
            || self.replies.iter().any(|r| r.live)
            || (matches!(self.case, 6 | 7) && (self.driver().restarts() != 1 || self.driver().faults() != 1))
        {
            fail("R03_RESOURCE_LEAK");
        }
        self.verify_secondary_denial(1);
        let cpu_total = self.retired_cpu + self.scheduler.cpu.iter().sum::<u64>();
        if cpu_total + self.scheduler.idle_ticks != self.scheduler.ticks {
            fail("R03_CPU_ACCOUNTING");
        }
        emit("r03_accounting",format_args!(",\"cpu_ticks\":{},\"idle_ticks\":{},\"total_ticks\":{},\"max_ready_wait\":{},\"starvation_bound\":{}",cpu_total,self.scheduler.idle_ticks,self.scheduler.ticks,self.scheduler.max_ready_wait,COUNT));
        emit("r03_complete",format_args!(",\"case\":{},\"ticks\":{},\"device_irqs\":{},\"driver_restarts\":{},\"driver_faults\":{},\"baseline_frames\":{},\"final_frames\":{},\"kernel_canary_preserved\":true,\"hardware_qualified\":false,\"release_qualified\":false",self.case,self.scheduler.ticks,self.irq_total,self.driver().restarts(),self.driver().faults(),self.baseline,self.memory.allocated()));
        io::exit(0x10)
    }
}
