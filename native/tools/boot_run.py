"""Real boot-chain executions on disposable regular files and an emulated TPM.

No physical disks, device passthrough, external network, or host mounts.
"""

import gzip
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import subprocess

from boot_build import verify_bundle
from boot_disk import verify_slot
from boot_verify import CASES, verify
from r03_disk import DISK_BYTES, inspect, assert_user_data
from r03_run import capture, disposable
from run import digest


def execute(
    build: Path,
    out: Path,
    disk: Path,
    case: str,
    *,
    qemu: Path,
    code: Path,
    variables: Path,
    data: Path,
    swtpm: Path,
    tpm_state: Path,
    nonce: str | None = None,
    ticket: bytes | None = None,
    fault_volume: Path | None = None,
    timeout=90,
    seed="0123456789abcdef0123456789abcdef",
) -> dict:
    if (
        case not in CASES
        or not 1 <= len(seed) <= 64
        or not seed.isascii()
        or not seed.isalnum()
    ):
        raise ValueError("unknown or unbounded boot execution")
    bundle = verify_bundle(build)
    loader_case, kernel_case, _, profile, _, _ = CASES[case]
    out, disk, tpm_state = (
        disposable(out, True),
        disposable(disk),
        disposable(tpm_state, True),
    )
    if (
        disk.parent != out.parent
        or not disk.is_file()
        or disk.stat().st_size != DISK_BYTES
    ):
        raise ValueError("existing disposable 32 MiB disk in the suite root required")
    nonce = secrets.token_hex(16) if nonce is None else nonce
    if len(nonce) != 32 or any(c not in "0123456789abcdef" for c in nonce):
        raise ValueError("invalid boot challenge")
    if loader_case.startswith("rollback") and (ticket is None or len(ticket) != 192):
        raise ValueError("explicit bounded kernel rollback ticket required")
    if ticket is not None and not loader_case.startswith("rollback"):
        raise ValueError("rollback authority supplied to another operation")
    volume = build / ("recovery-boot.img" if case == "recovery" else "boot.img")
    if fault_volume is not None:
        fault_volume = disposable(fault_volume)
        if (
            case != "bad-bootstrap-signature"
            or not fault_volume.is_file()
            or fault_volume.stat().st_size != volume.stat().st_size
        ):
            raise ValueError(
                "only the explicit negative bootstrap test accepts a fault volume"
            )
        volume = fault_volume
    readonly = profile in ("recovery", "rollback", "reject")
    out.mkdir(parents=True, exist_ok=False)
    shutil.copyfile(variables, out / "OVMF_VARS.fd")
    cmd = [
        str(qemu),
        "-machine",
        "pc-q35-8.2,accel=tcg",
        "-cpu",
        "qemu64",
        "-smp",
        "1",
        "-m",
        "256M",
        "-nodefaults",
        "-display",
        "none",
        "-monitor",
        "none",
        "-nic",
        "none",
        "-no-reboot",
        "-icount",
        "shift=0,align=off,sleep=off",
        "-rtc",
        "base=2026-01-01T00:00:00,clock=vm",
        "-drive",
        "if=pflash,format=raw,unit=0,readonly=on,file=" + str(code),
        "-drive",
        "if=pflash,format=raw,unit=1,file=" + str(out / "OVMF_VARS.fd"),
        "-drive",
        "if=none,id=boot,format=raw,readonly=on,file=" + str(volume),
        "-device",
        "virtio-blk-pci,drive=boot,addr=0x4",
        "-device",
        "intel-iommu,intremap=on,caching-mode=on,aw-bits=39",
        "-drive",
        "if=none,id=store,format=raw,cache=writeback,file="
        + str(disk)
        + (",readonly=on" if readonly else ""),
        "-device",
        "virtio-blk-pci,drive=store,addr=0x5,disable-legacy=on,iommu_platform=on,num-queues=1,queue-size=128",
        "-device",
        "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-serial",
        "file:" + str(out / "serial.log"),
        "-L",
        str(data),
    ]
    for name, value in (
        ("nonce", nonce),
        ("r03-case", kernel_case),
        ("boot-case", loader_case),
        ("user-data", seed),
    ):
        cmd += ["-fw_cfg", "name=opt/phikernel/" + name + ",string=" + value]
    if case in ("stage-complete", "stage-interrupted", "restage-after-interruption"):
        cmd += [
            "-fw_cfg",
            "name=opt/phikernel/installer,string="
            + ("cut" if case == "stage-interrupted" else "stage"),
        ]
        for name, path in (
            ("kernel-candidate", build / "kernel2/BOOTX64.EFI"),
            ("kernel-manifest", build / "kernel2.sig"),
        ):
            cmd += ["-fw_cfg", "name=opt/phikernel/" + name + ",file=" + str(path)]
    if ticket is not None:
        (out / "kernel-rollback-ticket.bin").write_bytes(ticket)
        cmd += [
            "-fw_cfg",
            "name=opt/phikernel/kernel-rollback-ticket,file="
            + str(out / "kernel-rollback-ticket.bin"),
        ]
    if profile in ("recovery", "rollback"):
        # A fresh host selector is still insufficient to override read-only
        # verified-boot policy. The kernel must ignore this admission request.
        cmd += ["-fw_cfg", "name=opt/phikernel/installer,string=stage"]
    before = inspect(disk)
    record = {
        "schema": "phikernel.native.boot.execution.v1",
        "kind": "QEMU_TCG_EXECUTION",
        "status": "STARTED",
        "case": case,
        "loader_case": loader_case,
        "kernel_case": kernel_case,
        "nonce": nonce,
        "seed": seed,
        "build": bundle,
        "command": cmd,
        "boot_volume_sha256": digest(volume),
        "boot_volume_fault_injection": fault_volume is not None,
        "disk_readonly": readonly,
        "disk_file": disk.name,
        "disk_before_sha256": digest(disk),
        "disk_before": before,
        "qemu_version": subprocess.check_output(
            [str(qemu), "--version"], text=True
        ).splitlines()[0],
        "qemu_sha256": digest(qemu),
        "ovmf_code_sha256": digest(code),
        "fresh_variables_sha256": digest(variables),
        "rom_sha256": {
            p.name: digest(p) for p in sorted(data.glob("*.rom")) if p.is_file()
        },
        "assumptions": [
            "honest host, firmware, runner, compiler and VM",
            "trusted unchanged loader",
            "public development signing root",
        ],
        "physical_hardware_qualified": False,
        "release_qualified": False,
    }
    capture(cmd, out, record, tpm_state=tpm_state, swtpm=swtpm, timeout=timeout)
    record.update(disk_after_sha256=digest(disk), disk_after=inspect(disk))
    serial = (out / "serial.log").read_bytes() if (out / "serial.log").exists() else b""
    record["serial_sha256"] = hashlib.sha256(serial).hexdigest()
    try:
        proof = verify(
            serial.decode("utf-8", errors="strict"),
            bundle,
            nonce,
            case,
            record["returncode"],
            record["timed_out"],
            require_qi=True,
        )
        record.update(
            boot_event_count=len(proof["boot_events"]),
            native_event_count=len(proof["native_events"]),
            kernel_started=proof["kernel_started"],
        )
        if (
            case
            not in (
                "provision",
                "stage-complete",
                "stage-interrupted",
                "restage-after-interruption",
            )
            and record["disk_before_sha256"] != record["disk_after_sha256"]
        ):
            raise ValueError("non-install/recovery boot modified persistent storage")
        assert_user_data(record["disk_after"], seed, transaction_uids=(0, 1001))
        if case in (
            "stage-complete",
            "stage-interrupted",
            "restage-after-interruption",
        ):
            record["staged_slot"] = verify_slot(
                disk,
                (build / "kernel2/BOOTX64.EFI").read_bytes(),
                (build / "kernel2.sig").read_bytes(),
                complete=case != "stage-interrupted",
            )
        if (
            verify_bundle(build) != bundle
            or digest(volume) != record["boot_volume_sha256"]
        ):
            raise ValueError("boot input artifacts changed during execution")
        record["status"] = "VM_VERIFIED"
    except (ValueError, UnicodeError) as error:
        record.update(status="REJECTED", verification_error=str(error))
        (out / "execution.json").write_text(json.dumps(record, indent=2) + "\n")
        raise
    (out / "disk-after.img.gz").write_bytes(
        gzip.compress(disk.read_bytes(), compresslevel=9, mtime=0)
    )
    record["disk_snapshot_sha256"] = digest(out / "disk-after.img.gz")
    (out / "execution.json").write_text(json.dumps(record, indent=2) + "\n")
    return record
