"""Twenty-two actual VM boots for signed kernel continuity and independent recovery.

The host mutations below are explicitly labeled negative fault injection. Normal
files, metadata, kernel parts and final manifests are written only by the guest.
Private emulated TPM forks are controlled test branches, never public evidence.
"""

import argparse
import hashlib
import json
from pathlib import Path
import secrets
import shutil
import struct

from boot_build import compile_bundle, payloads, rollback_ticket, channel, verify_bundle
from boot_disk import files
from boot_run import execute
from boot_verify import CASES, verify
from boot_volume import make_boot_volume
from r03_disk import BANKS, inspect
from r03_run import disposable, new_disk, snapshot_state
from r03_suite import rollback_ticket as application_rollback_ticket
from r03_userspace import sign_manifest
from run import digest


def inject_files(disk: Path, replacements: dict[str, bytes]) -> dict:
    """Negative test only: mutate existing files and recompute nonsecret FS hashes.

    This deliberately passes the filesystem integrity layer to exercise the
    independent kernel-signature/image/PE checks in the real loader.
    """
    before = inspect(disk)
    data = bytearray(disk.read_bytes())
    changed = []
    for bank in before["banks"]:
        if bank["status"] != "VALID":
            continue
        offset = (bank["sector"] + 1) * 512
        raw = bytearray(data[offset : offset + bank["snapshot_bytes"]])
        wanted = {
            item["inode"]: (path, replacements[path])
            for path, item in bank["entries"].items()
            if path in replacements
        }
        at = 64
        for inode in range(32):
            length = struct.unpack_from("<I", raw, at + 16)[0]
            if inode in wanted:
                path, value = wanted[inode]
                if len(value) != length:
                    raise ValueError(
                        "negative fault injection preserves bounded inode sizes"
                    )
                raw[at + 80 : at + 80 + length] = value
                changed.append({"bank": BANKS.index(bank["sector"]), "path": path})
            at += 80 + length
        data[offset : offset + len(raw)] = raw
        header = bank["sector"] * 512
        data[header + 24 : header + 56] = hashlib.sha256(raw).digest()
        data[header + 480 : header + 512] = hashlib.sha256(
            data[header : header + 480]
        ).digest()
    if not changed:
        raise ValueError("negative fault target absent")
    disk.write_bytes(data)
    after = inspect(disk)
    if after["contains_corruption"] or after["active"] is None:
        raise ValueError("fault injection failed to preserve filesystem validity")
    return {
        "schema": "phikernel.native.boot.host-fault.v1",
        "kind": "HOST_NEGATIVE_FAULT_INJECTION",
        "before_sha256": before["disk_sha256"],
        "after_sha256": after["disk_sha256"],
        "mutations": changed,
        "filesystem_hashes_recomputed": True,
        "normal_guest_data_generated_by_host": False,
    }


def qualify(out: Path, tools: dict, *, require_clean=True, skip_build=False) -> dict:
    out = disposable(out, True)
    if not skip_build:
        out.mkdir(parents=True, exist_ok=False)
        compile_bundle(out / "build", reproducible=True, require_clean=require_clean)
    bundle = verify_bundle(out / "build")
    if require_clean and (bundle["dirty"] or not bundle["reproducible_two_builds"]):
        raise ValueError("clean reproducible boot bundle required")
    records = []

    def copy(source, name):
        destination = out / name
        if destination.exists():
            raise ValueError("will not overwrite a suite artifact")
        shutil.copyfile(source, destination)
        return destination

    def fork(source, name):
        target = out / name
        shutil.copytree(source, target)
        (out / (name + "-test-fork.json")).write_text(
            json.dumps(
                {
                    "schema": "phikernel.native.boot.private-test-fork.v1",
                    "purpose": "CONTROLLED_TEST_BRANCH",
                    "source": source.name,
                    "fork": name,
                    "private_state_exported": False,
                    "source_state_hashes": snapshot_state(source),
                    "fork_state_hashes": snapshot_state(target),
                },
                indent=2,
            )
            + "\n"
        )
        return target

    def run(case, disk, state, **kw):
        record = execute(
            out / "build",
            out / (case + "-run"),
            disk,
            case,
            tpm_state=state,
            **tools,
            **kw,
        )
        summary = {
            "case": case,
            "execution": case + "-run/execution.json",
            "status": record["status"],
            "source_commit": bundle["commit"],
            "boot_volume_sha256": record["boot_volume_sha256"],
            "serial_sha256": record["serial_sha256"],
            "disk_before_sha256": record["disk_before_sha256"],
            "disk_after_sha256": record["disk_after_sha256"],
            "nonce": record["nonce"],
            "kernel_started": record["kernel_started"],
        }
        records.append(summary)
        print(json.dumps(summary), flush=True)
        return record

    state = out / "private-tpm-main"
    disk = new_disk(out / "provision.img")
    run("provision", disk, state)
    baseline = copy(disk, "baseline-generation-2.img")
    baseline_state = fork(state, "private-tpm-before-stage")
    run("restart-v1", copy(baseline, "restart-v1.img"), state)
    staged = copy(baseline, "staged-complete.img")
    run("stage-complete", staged, state)
    before_activation = fork(state, "private-tpm-before-activation")
    updated = copy(staged, "updated.img")
    run("activate-v2", updated, state)
    run("restart-v2", updated, state)
    run("old-disk", copy(baseline, "old-disk.img"), state)

    _, content = files(staged)
    broken = copy(staged, "bad-slot-signature.img")
    sig = bytearray(content["/boot/a/manifest"])
    sig[-1] ^= 1
    injection = inject_files(broken, {"/boot/a/manifest": bytes(sig)})
    (out / "bad-signature-injection.json").write_text(
        json.dumps(injection, indent=2) + "\n"
    )
    run("bad-slot-signature", broken, state)
    broken = copy(staged, "bad-slot-image.img")
    part = bytearray(content["/boot/a/p00"])
    part[-1] ^= 1
    injection = inject_files(broken, {"/boot/a/p00": bytes(part)})
    (out / "bad-image-injection.json").write_text(
        json.dumps(injection, indent=2) + "\n"
    )
    run("bad-slot-image", broken, state)
    volume_files = payloads(out / "build")
    sig = bytearray(volume_files["EFI/PHI/KERNEL.SIG"])
    sig[-1] ^= 1
    volume_files["EFI/PHI/KERNEL.SIG"] = bytes(sig)
    bad_volume = out / "bad-bootstrap.img"
    bad_volume.write_bytes(make_boot_volume(volume_files))
    (out / "bootstrap-signature-injection.json").write_text(
        json.dumps(
            {
                "schema": "phikernel.native.boot.host-fault.v1",
                "kind": "HOST_NEGATIVE_FAULT_INJECTION",
                "before_sha256": bundle["boot_image_sha256"],
                "after_sha256": digest(bad_volume),
                "path": "EFI/PHI/KERNEL.SIG",
                "signature_byte_xor": 1,
                "normal_guest_data_generated_by_host": False,
            },
            indent=2,
        )
        + "\n"
    )
    run("bad-bootstrap-signature", updated, state, fault_volume=bad_volume)
    run("recovery", updated, state)
    nonce = secrets.token_hex(16)
    ticket = rollback_ticket(nonce, (out / "build/kernel1/BOOTX64.EFI").read_bytes())
    rollback_disk = copy(baseline, "explicit-rollback.img")
    run(
        "rollback-wrong-nonce",
        rollback_disk,
        state,
        nonce=secrets.token_hex(16),
        ticket=ticket,
    )
    bad_ticket = bytearray(ticket)
    bad_ticket[-1] ^= 1
    run(
        "rollback-bad-signature",
        rollback_disk,
        state,
        nonce=nonce,
        ticket=bytes(bad_ticket),
    )
    run(
        "rollback-app-domain",
        rollback_disk,
        state,
        nonce=nonce,
        ticket=application_rollback_ticket(
            nonce, (out / "build/kernel1/BOOTX64.EFI").read_bytes()
        ),
    )
    run("rollback-authorized", rollback_disk, state, nonce=nonce, ticket=ticket)
    run("rollback-replay", rollback_disk, state, nonce=nonce, ticket=ticket)
    interrupted = copy(baseline, "stage-interrupted.img")
    cut_state = fork(baseline_state, "private-tpm-stage-interruption")
    run("stage-interrupted", interrupted, cut_state)
    run("after-stage-interruption", interrupted, cut_state)
    run("restage-after-interruption", interrupted, cut_state)
    run("activate-restaged", interrupted, cut_state)
    activation = copy(staged, "activation-interrupted.img")
    activation_state = fork(before_activation, "private-tpm-activation-interruption")
    run("activate-interrupted", activation, activation_state)
    run("after-activation-interruption", activation, activation_state)
    malformed = bytearray((out / "build/kernel2/BOOTX64.EFI").read_bytes())
    pe_offset = struct.unpack_from("<I", malformed, 60)[0]
    struct.pack_into(
        "<H", malformed, pe_offset + 24 + 68, 3
    )  # signed non-UEFI subsystem
    new_signature = sign_manifest(bytes(malformed), 2, 2, 0, 0, channel())
    broken = copy(staged, "signed-malformed-pe.img")
    replacement = {
        "/boot/a/p00": bytes(malformed[:32768]),
        "/boot/a/manifest": new_signature,
    }
    injection = inject_files(broken, replacement)
    injection["malformed_candidate_has_valid_development_signature"] = True
    (out / "malformed-pe-injection.json").write_text(
        json.dumps(injection, indent=2) + "\n"
    )
    malformed_state = fork(before_activation, "private-tpm-malformed-pe")
    run("bad-pe", broken, malformed_state)
    if {r["case"] for r in records} != set(CASES) or len(records) != 22:
        raise ValueError("incomplete boot qualification")
    # Reverify the retained bytes, never summary status alone.
    for record in records:
        execution = out / record["execution"]
        retained = json.loads(execution.read_text())
        raw = execution.with_name("serial.log")
        if digest(raw) != record["serial_sha256"]:
            raise ValueError("retained execution changed")
        verify(
            raw.read_text(),
            bundle,
            retained["nonce"],
            retained["case"],
            retained["returncode"],
            retained["timed_out"],
        )
    result = {
        "schema": "phikernel.native.boot.suite.v1",
        "status": "EMULATION_VERIFIED",
        "source_commit": bundle["commit"],
        "source_sha256": bundle["source_sha256"],
        "boot_image_sha256": bundle["boot_image_sha256"],
        "independent_recovery_boot_image_sha256": bundle["recovery_boot_image_sha256"],
        "executions": records,
        "retained_fourteen_plus_thirteen_vm_cases_required": True,
        "signing_scope": "PUBLIC_DEVELOPMENT_TEST_ROOT",
        "update_scope": "BOUNDED_KERNEL_EPOCH_1_TO_2",
        "rollback_scope": "EXPLICIT_ONE_USE_READ_ONLY_KERNEL_ROLLBACK",
        "replay_test_reuses_only_the_signed_ticket_challenge": True,
        "private_tpm_state_exported": False,
        "physical_hardware_qualified": False,
        "production_update_root_qualified": False,
        "secure_boot_qualified": False,
        "general_purpose_os_qualified": False,
        "release_qualified": False,
    }
    (out / "suite.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--development-dirty", action="store_true")
    p.add_argument(
        "--skip-build",
        action="store_true",
        help="development only; exact artifact hashes still checked",
    )
    for name in ("qemu", "ovmf-code", "ovmf-vars", "qemu-data", "swtpm"):
        p.add_argument("--" + name, type=Path, required=True)
    a = p.parse_args()
    if a.skip_build and not a.development_dirty:
        p.error("exact-head qualification requires fresh builds")
    tools = {
        "qemu": a.qemu.resolve(),
        "code": a.ovmf_code.resolve(),
        "variables": a.ovmf_vars.resolve(),
        "data": a.qemu_data.resolve(),
        "swtpm": a.swtpm.resolve(),
    }
    qualify(
        a.out, tools, require_clean=not a.development_dirty, skip_build=a.skip_build
    )
