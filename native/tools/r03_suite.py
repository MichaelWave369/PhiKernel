"""Actual native filesystem, isolation, update and recovery qualification suite.

This suite supplements all fourteen R0.1/R0.2 VM cases; it replaces none.
"""

import argparse
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import struct

from build import build
from r03_run import execute, new_disk, disposable
from r03_disk import inspect, BANKS
from r03_userspace import SEED
from run import digest


def rollback_ticket(nonce: str, application: bytes) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    raw = bytearray(128)
    raw[:8] = b"PHIRB003"
    for offset, value in ((8, 2), (16, 1), (24, 1), (80, 1), (88, 2), (96, 3)):
        struct.pack_into("<Q", raw, offset, value)
    raw[32:64] = hashlib.sha256(application).digest()
    raw[64:80] = bytes.fromhex(nonce)
    return bytes(raw) + Ed25519PrivateKey.from_private_bytes(SEED).sign(
        b"PHI-ROLLBACK-V3\0" + raw
    )


def qualify(
    out: Path, tools: dict, require_clean: bool, skip_build: bool = False
) -> dict:
    out = disposable(out, True)
    if not skip_build:
        out.mkdir(parents=True, exist_ok=False)
        for mode in ("r03", "r03-recovery"):
            build(out / mode, mode, True, require_clean)
    records = []

    def copy(source, name):
        destination = out / name
        if destination.exists():
            raise ValueError("will not overwrite an execution disk")
        shutil.copyfile(source, destination)
        return destination

    def run(name, disk, case, recovery=False, **kwargs):
        record = execute(
            out / ("r03-recovery" if recovery else "r03"),
            out / name,
            disk,
            case,
            **tools,
            **kwargs,
        )
        records.append(
            {
                "execution": name + "/execution.json",
                "case": case,
                "status": record["status"],
                "serial_sha256": record["serial_sha256"],
                "disk_before_sha256": record["disk_before_sha256"],
                "disk_after_sha256": record["disk_after_sha256"],
                "nonce": record["nonce"],
                "source_commit": record["build"]["commit"],
                "efi_sha256": record["build"]["efi_sha256"],
            }
        )
        print(json.dumps(records[-1]), flush=True)
        return record

    volume = new_disk(out / "format.img")
    run("format-run", volume, "format")
    baseline = copy(volume, "committed-generation-2.img")
    run("restart-run", copy(baseline, "restart.img"), "restart")
    interrupted = copy(baseline, "interrupted.img")
    run("interrupted-run", interrupted, "interrupt")
    after_cut = copy(interrupted, "after-interruption.img")
    observation = inspect(after_cut)
    if (
        observation["active"]["generation"] != 2
        or not observation["contains_corruption"]
    ):
        raise ValueError(
            "interrupted write did not leave a detectable torn inactive bank"
        )
    run("recover-run", interrupted, "recover")
    corrupted = copy(after_cut, "corrupted.img")
    raw = bytearray(corrupted.read_bytes())
    offsets = []
    for sector in BANKS:
        offset = (sector + 1) * 512
        raw[offset] ^= 1
        offsets.append(offset)
    corrupted.write_bytes(raw)
    (out / "corruption-injection.json").write_text(
        json.dumps(
            {
                "schema": "phikernel.native.r03.host-fault-injection.v1",
                "kind": "HOST_DISK_CORRUPTION_TEST",
                "before_sha256": digest(after_cut),
                "after_sha256": digest(corrupted),
                "xor": 1,
                "offsets": offsets,
                "normal_guest_data_generated_by_host": False,
            },
            indent=2,
        )
        + "\n"
    )
    run("corruption-run", corrupted, "corrupt")
    run(
        "independent-recovery-run",
        copy(baseline, "recovery.img"),
        "recovery",
        recovery=True,
        readonly=True,
    )
    for case in ("driver-fault", "dma-fault"):
        run(case + "-run", new_disk(out / (case + ".img")), case)
    application = copy(baseline, "application-update.img")
    state = out / "private-tpm-state"
    run("signed-update-run", application, "update", tpm_state=state)
    nonce = secrets.token_hex(16)
    ticket = rollback_ticket(
        nonce, (out / "r03/target/services/application1.elf").read_bytes()
    )
    rollback_disk = copy(baseline, "rollback.img")
    run(
        "disk-rollback-run",
        rollback_disk,
        "disk-rollback",
        readonly=True,
        tpm_state=state,
    )
    run(
        "wrong-nonce-run",
        rollback_disk,
        "rollback-wrong-nonce",
        recovery=True,
        readonly=True,
        tpm_state=state,
        nonce=secrets.token_hex(16),
        ticket=ticket,
    )
    run(
        "authorized-rollback-run",
        rollback_disk,
        "rollback",
        recovery=True,
        readonly=True,
        tpm_state=state,
        nonce=nonce,
        ticket=ticket,
    )
    run(
        "rollback-replay-run",
        rollback_disk,
        "rollback-replay",
        recovery=True,
        readonly=True,
        tpm_state=state,
        nonce=nonce,
        ticket=ticket,
    )
    if len(records) != 13 or len({r["source_commit"] for r in records}) != 1:
        raise ValueError("incomplete or mixed-source qualification")
    result = {
        "schema": "phikernel.native.r03.suite.v1",
        "status": "EMULATION_VERIFIED",
        "executions": records,
        "source_commit": records[0]["source_commit"],
        "original_fourteen_vm_cases_still_required": True,
        "replay_test_reuses_only_the_signed_ticket_challenge": True,
        "signing_scope": "PUBLIC_DEVELOPMENT_TEST_ROOT",
        "update_scope": "USER_APPLICATION_CHANNEL_ONLY",
        "independent_recovery_scope": "SEPARATE_READ_ONLY_REFERENCE_BOOT_IMAGE",
        "physical_hardware_qualified": False,
        "production_update_root_qualified": False,
        "general_purpose_os_qualified": False,
        "release_qualified": False,
    }
    (out / "suite.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--require-clean", action="store_true")
    parser.add_argument(
        "--skip-build",
        action="store_true",
        help="development only; retained artifact identity is still checked",
    )
    for name in ("qemu", "ovmf-code", "ovmf-vars", "qemu-data", "swtpm"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    if args.require_clean and args.skip_build:
        parser.error("exact-head qualification requires fresh builds")
    tools = {
        "qemu": args.qemu.resolve(),
        "code": args.ovmf_code.resolve(),
        "variables": args.ovmf_vars.resolve(),
        "data": args.qemu_data.resolve(),
        "swtpm": args.swtpm.resolve(),
    }
    qualify(args.out, tools, args.require_clean, args.skip_build)
