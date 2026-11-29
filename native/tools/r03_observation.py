"""Normalized public R0.3 observations; these files convey no authority."""

import argparse
import json
from pathlib import Path

from build import REPO, run, source_files
from contracts import strict_json
from run import digest, verify_artifacts
from r03_verify import CASES, verify

R03_PROFILE = "X86_64_QEMU_R03_STORAGE_DRIVER_REFERENCE"
R03_LIMITS = {
    "vcpus": 1,
    "process_slots": 8,
    "filesystem_nodes": 32,
    "file_bytes": 32768,
    "name_bytes": 48,
    "path_bytes": 256,
    "path_depth": 8,
    "queue_messages": 4,
    "ipc_payload_bytes": 512,
    "open_file_handles": 32,
    "dma_pages": 32,
    "device_functions": 1,
    "component_image_bytes": 65536,
    "driver_restart_budget": 1,
    "rollback_ticket_bytes": 192,
    "clock_unit": "APIC_TICK",
}
R03_SCOPE = {
    "signing_root": "PUBLIC_DEVELOPMENT_TEST_ROOT",
    "update": "USER_APPLICATION_CHANNEL_ONLY",
    "recovery": "SEPARATE_READ_ONLY_REFERENCE_BOOT_IMAGE",
    "hardware": "VIRTUAL_REFERENCE_ONLY",
    "required_executions": 13,
}
OBSERVATIONS_R03 = {
    "native_boot": True,
    "firmware_handoff": True,
    "supervisor_page_faults": True,
    "timer_interrupts": True,
    "user_processes": True,
    "persistent_storage": True,
    "native_network": False,
    "native_graphics": False,
    "hardware_qualified": False,
    "release_qualified": False,
    "native_filesystem": True,
    "storage_service_isolation": True,
    "user_driver_service": True,
    "iommu_dma_denial": True,
    "interrupt_remapping": True,
    "driver_fault_recovery": True,
    "signed_component_updates": True,
    "rollback_replay_denial": True,
    "disk_replay_denial": True,
    "readonly_recovery": True,
    "kernel_image_updates": False,
    "production_signing_keys": False,
    "model_in_kernel": False,
}


def export(suite: Path) -> dict:
    record = strict_json((suite / "suite.json").read_text())
    if (
        record.get("status") != "EMULATION_VERIFIED"
        or set(r["case"] for r in record["executions"]) != set(CASES)
        or len(record["executions"]) != 13
    ):
        raise ValueError("all thirteen actual R0.3 executions required")
    manifest = verify_artifacts(suite / "r03")
    if (
        manifest["dirty"] is not False
        or manifest["reproducible_two_builds"] is not True
        or manifest["commit"] != run(["git", "rev-parse", "HEAD"], cwd=REPO)
        or manifest["source_files"] != source_files()
    ):
        raise ValueError("exact clean reproducible current source required")
    recovery = verify_artifacts(suite / "r03-recovery")
    if (
        recovery["dirty"] is not False
        or recovery["reproducible_two_builds"] is not True
        or recovery["source_files"] != manifest["source_files"]
        or recovery["commit"] != manifest["commit"]
    ):
        raise ValueError("independent recovery image identity differs")
    for entry in record["executions"]:
        directory = suite / entry["execution"]
        if not directory.resolve().is_relative_to(suite.resolve()):
            raise ValueError("execution path escaped suite")
        execution = strict_json(directory.read_text())
        expected = (
            recovery
            if execution["case"]
            in ("recovery", "rollback", "rollback-replay", "rollback-wrong-nonce")
            else manifest
        )
        if execution["build"] != expected:
            raise ValueError("execution used another boot image")
        disk = suite / execution["disk_file"]
        if disk.parent != suite or digest(disk) != execution["disk_after_sha256"]:
            raise ValueError("persistent disk snapshot identity differs")
        log = directory.parent / "serial.log"
        if (
            execution["status"] != "VM_VERIFIED"
            or execution["build"]["commit"] != manifest["commit"]
            or digest(log) != execution["serial_sha256"]
            or entry["serial_sha256"] != execution["serial_sha256"]
        ):
            raise ValueError("execution receipt identity differs")
        verify(
            log.read_bytes().decode(),
            execution["build"],
            execution["nonce"],
            execution["case"],
            execution["returncode"],
            execution["timed_out"],
        )
    execution = strict_json((suite / "format-run/execution.json").read_text())
    return {
        "schema": "phikernel.native.observation.v3",
        "repository": "MichaelWave369/PhiKernel",
        "commit": manifest["commit"],
        "source_sha256": manifest["source_sha256"],
        "image_sha256": manifest["image_sha256"],
        "serial_sha256": execution["serial_sha256"],
        "firmware_code_sha256": execution["ovmf_code_sha256"],
        "execution_kind": "QEMU_TCG_EXECUTION",
        "reported_status": "EMULATION_VERIFIED",
        "authority": "NONE",
        "grants": [],
        "reference_profile": R03_PROFILE,
        "limits": dict(R03_LIMITS),
        "scope": dict(R03_SCOPE),
        "observations": dict(OBSERVATIONS_R03),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = export(args.suite.resolve())
    with args.output.open("x") as stream:
        stream.write(json.dumps(result, indent=2) + "\n")
