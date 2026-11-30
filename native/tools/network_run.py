"""Execute the isolated one-device native network profile with a local test peer."""

import argparse
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import socket
import subprocess

from build import source_files
from contracts import strict_json
from network_peer import Peer
from network_verify import CASES, verify
from r03_run import capture, disposable
from run import digest, verify_artifacts


def execute(
    build: Path,
    out: Path,
    case: str,
    *,
    qemu: Path,
    code: Path,
    variables: Path,
    data: Path,
    timeout=90,
) -> dict:
    if case not in CASES:
        raise ValueError("unknown native network case")
    build = build.resolve()
    manifest = verify_artifacts(build)
    if manifest["mode"] != "r03-network":
        raise ValueError("explicit native network profile required")
    out = disposable(out, True)
    out.mkdir(parents=True, exist_ok=False)
    nonce = secrets.token_hex(16)
    shutil.copyfile(variables, out / "OVMF_VARS.fd")
    network, endpoint = socket.socketpair()
    peer = Peer(
        endpoint, out / "wire", nonce, case == "network-no-peer", case == "dma-fault"
    )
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
        "-netdev",
        "socket,id=native-peer,fd=" + str(network.fileno()),
        "-device",
        "virtio-net-pci,netdev=native-peer,addr=0x5,disable-legacy=on,iommu_platform=on,mac=52:54:00:36:90:01",
        "-device",
        "isa-debug-exit,iobase=0xf4,iosize=0x04",
        "-serial",
        "file:" + str(out / "serial.log"),
        "-L",
        str(data),
    ]
    for name, value in [("nonce", nonce), ("r03-case", case), ("user-data", nonce)]:
        cmd += ["-fw_cfg", "name=opt/phikernel/" + name + ",string=" + value]
    record = {
        "schema": "phikernel.native.network.execution.v1",
        "kind": "QEMU_TCG_EXECUTION",
        "status": "STARTED",
        "case": case,
        "nonce": nonce,
        "build": manifest,
        "command": cmd,
        "qemu_version": subprocess.check_output(
            [str(qemu), "--version"], text=True
        ).splitlines()[0],
        "qemu_sha256": digest(qemu),
        "ovmf_code_sha256": digest(code),
        "fresh_variables_sha256": digest(variables),
        "rom_sha256": {
            p.name: digest(p) for p in sorted(data.glob("*.rom")) if p.is_file()
        },
        "network_scope": "LOCAL_ANONYMOUS_UNIX_TEST_PEER",
        "external_network_used": False,
        "native_storage_in_profile": False,
        "simultaneous_storage_and_network_qualified": False,
        "physical_hardware_qualified": False,
        "release_qualified": False,
        "assumptions": [
            "honest host, runner, compiler, firmware and VM",
            "trusted unchanged selected boot image",
            "public development signing root",
        ],
    }
    peer.start()
    try:
        capture(
            cmd,
            out,
            record,
            tpm_state=None,
            swtpm=None,
            timeout=timeout,
            extra_fds=(network.fileno(),),
        )
    finally:
        network.close()
        peer.finish()
    serial = (out / "serial.log").read_bytes() if (out / "serial.log").exists() else b""
    record["serial_sha256"] = hashlib.sha256(serial).hexdigest()
    record["wire_sha256"] = {
        name: digest(out / "wire" / name)
        for name in ["guest.frames", "test-peer.frames", "peer.json"]
    }
    try:
        events = verify(
            serial.decode("utf-8", errors="strict"),
            manifest,
            nonce,
            case,
            record["returncode"],
            record["timed_out"],
            strict_json((out / "wire/peer.json").read_text()),
            (out / "wire/guest.frames").read_bytes(),
            (out / "wire/test-peer.frames").read_bytes(),
            require_qi=True,
        )
        if (
            verify_artifacts(build) != manifest
            or source_files() != manifest["source_files"]
        ):
            raise ValueError("network source or image changed during execution")
        record["event_count"] = len(events)
        record["status"] = (
            "DEVELOPMENT_VM_VERIFIED" if manifest["dirty"] else "VM_VERIFIED"
        )
    except (ValueError, UnicodeError) as error:
        record.update(status="REJECTED", verification_error=str(error))
        (out / "execution.json").write_text(json.dumps(record, indent=2) + "\n")
        raise
    (out / "execution.json").write_text(json.dumps(record, indent=2) + "\n")
    return record


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ["build", "out", "qemu", "ovmf-code", "ovmf-vars", "qemu-data"]:
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--case", choices=CASES, required=True)
    a = p.parse_args()
    r = execute(
        a.build,
        a.out,
        a.case,
        qemu=a.qemu.resolve(),
        code=a.ovmf_code.resolve(),
        variables=a.ovmf_vars.resolve(),
        data=a.qemu_data.resolve(),
    )
    print(
        json.dumps(
            {k: r[k] for k in ["case", "status", "serial_sha256", "wire_sha256"]}
        )
    )
