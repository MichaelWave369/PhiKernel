"""Execute R0.3 against an explicitly disposable regular disk and virtual TPM.

No physical disk, external network, TPM passthrough or bare-metal operation is
supported. The anonymous Unix socket is inherited, with no listening endpoint.
"""

import argparse
import fcntl
import json
from pathlib import Path
import secrets
import shutil
import socket
import stat
import subprocess
import time

from build import NATIVE
from run import digest, verify_artifacts
from r03_disk import DISK_BYTES, inspect, assert_user_data
from r03_verify import CASES, verify


def disposable(path: Path, directory: bool = False) -> Path:
    if path.is_symlink():
        raise ValueError("symlink is not a disposable execution target")
    path = path.resolve()
    if not path.is_relative_to(NATIVE / "out") or any(
        c in str(path) for c in (",", "\n", "\r")
    ):
        raise ValueError("execution target must be an unambiguous native/out path")
    if path.exists() and not (
        path.is_dir() if directory else stat.S_ISREG(path.stat().st_mode)
    ):
        raise ValueError("only regular disposable files/directories are supported")
    return path


def new_disk(path: Path) -> Path:
    path = disposable(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.truncate(DISK_BYTES)
    return path


def snapshot_state(state: Path) -> dict:
    # Public hashes only. TPM private state is deliberately not an evidence export.
    return {
        p.name: digest(p)
        for p in sorted(state.iterdir())
        if p.is_file() and p.name != "runner.lock"
    }


def capture(
    cmd: list[str],
    out: Path,
    record: dict,
    *,
    tpm_state: Path | None,
    swtpm: Path | None,
    timeout: int,
    extra_fds: tuple[int, ...] = (),
) -> None:
    """Shared real-QEMU capture; callers independently verify their contracts."""
    process = None
    qemu_control = None
    lock = None
    log = None
    try:
        fds = extra_fds
        if tpm_state is not None:
            if swtpm is None:
                raise ValueError("swtpm executable required")
            state = disposable(tpm_state, True)
            state.mkdir(parents=True, exist_ok=True)
            lock = (state / "runner.lock").open("a+b")
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            record["tpm_before_sha256"] = snapshot_state(state)
            record["swtpm_sha256"] = digest(swtpm)
            record["swtpm_version"] = subprocess.check_output(
                [str(swtpm), "--version"], text=True
            ).splitlines()[0]
            qemu_control, tpm_control = socket.socketpair()
            log = (out / "swtpm.log").open("wb")
            process = subprocess.Popen(
                [
                    str(swtpm),
                    "socket",
                    "--tpmstate",
                    "dir=" + str(state),
                    "--ctrl",
                    "type=unixio,clientfd=" + str(tpm_control.fileno()),
                    "--tpm2",
                ],
                pass_fds=(tpm_control.fileno(),),
                stdout=log,
                stderr=log,
            )
            tpm_control.close()
            fds += (qemu_control.fileno(),)
            cmd += [
                "-chardev",
                "socket,id=chrtpm,fd=" + str(qemu_control.fileno()),
                "-tpmdev",
                "emulator,id=tpm0,chardev=chrtpm",
                "-device",
                "tpm-tis,tpmdev=tpm0",
            ]
        (out / "command.json").write_text(json.dumps(record, indent=2) + "\n")
        start = time.monotonic()
        try:
            result = subprocess.run(
                cmd, capture_output=True, timeout=timeout, pass_fds=fds
            )
            record.update(returncode=result.returncode, timed_out=False)
            (out / "qemu.stdout").write_bytes(result.stdout)
            (out / "qemu.stderr").write_bytes(result.stderr)
        except subprocess.TimeoutExpired as error:
            record.update(returncode=-1, timed_out=True)
            (out / "qemu.stdout").write_bytes(error.stdout or b"")
            (out / "qemu.stderr").write_bytes(error.stderr or b"")
        record["wall_seconds"] = round(time.monotonic() - start, 3)
    finally:
        if qemu_control is not None:
            qemu_control.close()
        if process is not None:
            process.terminate()
            process.wait(timeout=5)
            record["tpm_after_sha256"] = snapshot_state(state)
        if log is not None:
            log.close()
        if lock is not None:
            lock.close()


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
    readonly: bool = False,
    tpm_state: Path | None = None,
    swtpm: Path | None = None,
    nonce: str | None = None,
    ticket: bytes | None = None,
    seed: str = "0123456789abcdef0123456789abcdef",
    timeout: int = 60,
) -> dict:
    if (
        case not in CASES
        or not seed
        or len(seed) > 64
        or not seed.isascii()
        or not seed.isalnum()
    ):
        raise ValueError("invalid bounded reference input")
    manifest = verify_artifacts(build)
    dual = manifest["mode"] in ("r03-dual-discovery", "r03-dual-grant", "r03-dual-execute", "r03-dual-exchange", "r03-dual-service", "r03-dual-nic-retire", "r03-dual-nic-dma-retire", "r03-dual-nic-restart", "r03-dual-nic-dma-restart")
    nic_retire = manifest["mode"] in ("r03-dual-nic-retire", "r03-dual-nic-dma-retire", "r03-dual-nic-restart", "r03-dual-nic-dma-restart")
    service = manifest["mode"] in ("r03-dual-service", "r03-dual-nic-retire", "r03-dual-nic-dma-retire", "r03-dual-nic-restart", "r03-dual-nic-dma-restart")
    if nic_retire and case != "format":
        raise ValueError("invalid secondary fault case")
    exchange = manifest["mode"] == "r03-dual-exchange"
    active_nic = manifest["mode"] in ("r03-dual-execute", "r03-dual-exchange", "r03-dual-service", "r03-dual-nic-retire", "r03-dual-nic-dma-retire", "r03-dual-nic-restart", "r03-dual-nic-dma-restart")
    if active_nic and case != "format" and not (service and case in ("driver-fault", "dma-fault")):
        raise ValueError("invalid secondary execution case")
    if dual and ((case not in ("format", "dma-fault") and not (service and case == "driver-fault")) or readonly or tpm_state is not None):
        raise ValueError("invalid combined discovery case")
    disk = disposable(disk)
    if not disk.is_file() or disk.stat().st_size != DISK_BYTES:
        raise ValueError("an existing 32 MiB disposable regular disk is required")
    out = disposable(out, True)
    if disk.parent != out.parent:
        raise ValueError(
            "disk and execution directory must share their disposable suite root"
        )
    out.mkdir(parents=True, exist_ok=False)
    nonce = secrets.token_hex(16) if nonce is None else nonce
    if service:
        seed = nonce
    if len(nonce) != 32 or any(c not in "0123456789abcdef" for c in nonce):
        raise ValueError("invalid execution challenge")
    if (
        case
        in (
            "rollback",
            "rollback-replay",
            "rollback-wrong-nonce",
            "disk-rollback",
            "recovery",
        )
        and not readonly
    ):
        raise ValueError("recovery and rollback require a read-only device")
    if case in (
        "rollback",
        "rollback-replay",
        "rollback-wrong-nonce",
        "disk-rollback",
        "update",
    ) and (tpm_state is None or swtpm is None):
        raise ValueError("disk-independent virtual TPM required")
    if case in ("rollback", "rollback-replay", "rollback-wrong-nonce") and (
        ticket is None or len(ticket) != 192
    ):
        raise ValueError("explicit signed rollback ticket required")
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
        "if=none,id=boot,format=raw,readonly=on,file=" + str(build / "phikernel.img"),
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
        "-fw_cfg",
        "name=opt/phikernel/nonce,string=" + nonce,
        "-fw_cfg",
        "name=opt/phikernel/r03-case,string=" + case,
        "-fw_cfg",
        "name=opt/phikernel/user-data,string=" + seed,
        "-serial",
        "file:" + str(out / "serial.log"),
        "-L",
        str(data),
    ]
    if ticket is not None:
        (out / "rollback-ticket.bin").write_bytes(ticket)
        cmd += [
            "-fw_cfg",
            "name=opt/phikernel/rollback-ticket,file="
            + str(out / "rollback-ticket.bin"),
        ]
    record = {
        "schema": "phikernel.native.r03.execution.v1",
        "kind": "QEMU_TCG_EXECUTION",
        "case": case,
        "status": "STARTED",
        "nonce": nonce,
        "build": manifest,
        "command": cmd,
        "seed": seed,
        "disk_readonly": readonly,
        "disk_file": disk.name,
        "disk_before_sha256": digest(disk),
        "disk_before": inspect(disk),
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
            "honest host, runner, compiler and VM",
            "trusted unchanged kernel boot image",
            "public development signing root",
        ],
        "hardware_qualified": False,
        "release_qualified": False,
    }
    if dual:
        # A private inherited socketpair, with no network forwarding or host listener.
        nic, sealed_peer = socket.socketpair()
        try:
            cmd += ["-netdev", "socket,id=sealed-peer,fd=" + str(nic.fileno()),
                    "-device", "virtio-net-pci,netdev=sealed-peer,addr=0x6,disable-legacy=on,iommu_platform=on,romfile=,mac=52:54:00:36:90:" + ("01" if active_nic else "02")]
            if service:
                from network_peer import Peer
                peer = Peer(sealed_peer, out / "wire", nonce,
                            allow_denied_dma=manifest["mode"] in ("r03-dual-nic-dma-retire", "r03-dual-nic-dma-restart"))
                peer.start()
                try:
                    capture(cmd, out, record, tpm_state=None, swtpm=None, timeout=timeout,
                            extra_fds=(nic.fileno(),))
                finally:
                    nic.close()
                    peer.finish()
            elif exchange:
                from secondary_wire import ExchangePeer
                peer = ExchangePeer(sealed_peer, nonce, secrets.token_bytes(16), out)
                peer.start()
                try:
                    capture(cmd, out, record, tpm_state=None, swtpm=None, timeout=timeout,
                            extra_fds=(nic.fileno(),))
                finally:
                    nic.close()
                    peer.join(timeout=5)
                    if peer.is_alive():
                        sealed_peer.shutdown(socket.SHUT_RDWR)
                        peer.join(timeout=2)
                    if peer.is_alive():
                        raise ValueError("secondary exchange peer did not stop")
                    record["secondary_peer_error"] = peer.error
            else:
                capture(cmd, out, record, tpm_state=None, swtpm=None, timeout=timeout,
                        extra_fds=(nic.fileno(),))
            if active_nic and not exchange and not service:
                nic.close()
                sealed_peer.settimeout(2)
                wire = bytearray()
                while len(wire) <= 4096:
                    part = sealed_peer.recv(4097 - len(wire))
                    if not part:
                        break
                    wire.extend(part)
                (out / "secondary-wire.bin").write_bytes(wire)
        finally:
            nic.close()
            sealed_peer.close()
    else:
        capture(cmd, out, record, tpm_state=tpm_state, swtpm=swtpm, timeout=timeout)
    record["disk_after_sha256"] = digest(disk)
    record["disk_after"] = inspect(disk)
    serial = (out / "serial.log").read_bytes() if (out / "serial.log").exists() else b""
    record["serial_sha256"] = __import__("hashlib").sha256(serial).hexdigest()
    try:
        events = verify(
            serial.decode("utf-8", errors="strict"),
            manifest,
            nonce,
            case,
            record["returncode"],
            record["timed_out"],
            require_qi=True,
            dual_discovery=dual,
            require_secondary_stage=dual,
        )
        record["event_count"] = len(events)
        if service:
            from secondary_wire import verify_service_wire
            from contracts import strict_json
            # The serial verifier above has already required the actual
            # requester-48 fault, matching drain and storage continuation.
            # Only this profile can classify a terminal zero DMA artifact.
            dma_retirement_verified = manifest["mode"] in ("r03-dual-nic-dma-retire", "r03-dual-nic-dma-restart")
            dma_restart_verified = manifest["mode"] == "r03-dual-nic-dma-restart"
            if dma_retirement_verified and (
                sum(e["event"] == "r04_nic_dma_fault" for e in events) != 1
                or sum(e["event"] == "r04_nic_dma_drain" for e in events) != 1
            ):
                raise ValueError("missing verified secondary DMA retirement")
            if dma_restart_verified and sum(e["event"] == "r04_nic_restart" for e in events) != 1:
                raise ValueError("missing verified secondary DMA readmission")
            record["denied_dma_zero_frames"] = verify_service_wire(
                (out / "wire/guest.frames").read_bytes(),
                (out / "wire/test-peer.frames").read_bytes(),
                strict_json((out / "wire/peer.json").read_text()), nonce,
                verified_dma_retirement=dma_retirement_verified and not dma_restart_verified,
                verified_dma_restart=dma_restart_verified)
            record["wire_sha256"] = {name: digest(out / "wire" / name) for name in
                                      ("guest.frames", "test-peer.frames", "peer.json")}
        elif active_nic:
            from secondary_wire import verify_wire, verify_exchange
            wire_path = out / "secondary-wire.bin"
            if exchange:
                if record["secondary_peer_error"] is not None:
                    raise ValueError("secondary peer: " + record["secondary_peer_error"])
                inbound = out / "secondary-inbound.bin"
                verify_exchange(wire_path.read_bytes(), inbound.read_bytes(), nonce, events)
                record["secondary_inbound_sha256"] = digest(inbound)
            else:
                verify_wire(wire_path.read_bytes(), nonce)
            record["secondary_wire_sha256"] = digest(wire_path)
        if readonly or case in (
            "restart",
            "recover",
            "rollback",
            "rollback-replay",
            "rollback-wrong-nonce",
            "disk-rollback",
            "corrupt",
        ):
            if record["disk_before_sha256"] != record["disk_after_sha256"]:
                raise ValueError("read-only/recovery execution modified the disk")
        if case not in ("corrupt", "interrupt"):
            assert_user_data(record["disk_after"], seed, 3 if case == "update" else 2)
        if case == "corrupt" and record["disk_after"]["active"] is not None:
            raise ValueError("corruption test did not remove all valid roots")
        if (
            digest(build / "BOOTX64.EFI") != manifest["efi_sha256"]
            or digest(build / "phikernel.img") != manifest["image_sha256"]
        ):
            raise ValueError("executable changed during execution")
        record["status"] = "VM_VERIFIED"
    except (ValueError, UnicodeError) as error:
        record.update(status="REJECTED", verification_error=str(error))
        (out / "execution.json").write_text(json.dumps(record, indent=2) + "\n")
        raise
    (out / "execution.json").write_text(json.dumps(record, indent=2) + "\n")
    return record


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("build", "out", "disk", "qemu", "ovmf-code", "ovmf-vars", "qemu-data"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--case", choices=CASES, required=True)
    parser.add_argument("--readonly", action="store_true")
    parser.add_argument("--tpm-state", type=Path)
    parser.add_argument("--swtpm", type=Path)
    parser.add_argument("--ticket", type=Path)
    parser.add_argument("--nonce")
    args = parser.parse_args()
    result = execute(
        args.build.resolve(),
        args.out,
        args.disk,
        args.case,
        qemu=args.qemu.resolve(),
        code=args.ovmf_code.resolve(),
        variables=args.ovmf_vars.resolve(),
        data=args.qemu_data.resolve(),
        readonly=args.readonly,
        tpm_state=args.tpm_state,
        swtpm=args.swtpm,
        nonce=args.nonce,
        ticket=args.ticket.read_bytes() if args.ticket else None,
    )
    print(
        json.dumps(
            {
                k: result[k]
                for k in ("status", "case", "serial_sha256", "disk_after_sha256")
            }
        )
    )
