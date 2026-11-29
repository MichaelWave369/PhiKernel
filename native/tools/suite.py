"""Actual VM acceptance suite. No synthetic transcript can satisfy this command."""
import argparse
import json
import os
from pathlib import Path
import subprocess

from build import NATIVE, build
from run import execute, verify_artifacts, verify_transcript


def suite(out: Path, qemu: str, code: Path, variables: Path, require_clean=False):
    out = out.resolve()
    if out.exists() or not out.is_relative_to(NATIVE / "out"):
        raise ValueError("suite requires a fresh directory under native/out")
    out.mkdir(parents=True)
    results = {}
    for mode in ("normal", "stale-key", "panic", "unexpected-fault"):
        destination = out / mode
        build(destination, mode, reproducible=True, require_clean=require_clean)
        results[mode] = execute(destination, out / (mode + "-run"), qemu, code, variables)
    results["cold-restart"] = execute(out / "normal", out / "cold-restart-run", qemu, code, variables)
    if results["normal"]["nonce"] == results["cold-restart"]["nonce"]:
        raise ValueError("restart challenge was reused")
    original = results["normal"]
    raw = (out / "normal-run/serial.log").read_text()
    rejected = []
    cases = {
        "missing-evidence": "",
        "wrong-source": raw.replace(original["build"]["source_sha256"], "0" * 64),
        "wrong-commit": raw.replace(original["build"]["commit"], "0" * 40),
        "stale-transcript": (out / "cold-restart-run/serial.log").read_text(),
        "hardware-claim": raw.replace('"hardware_qualified":false', '"hardware_qualified":true'),
        "release-claim": raw.replace('"release_qualified":false', '"release_qualified":true'),
        "simulated-evidence": raw.replace('"event":"boot"', '"event":"boot","simulated":true'),
        "wrong-page-fault": raw.replace('"error":17', '"error":0'),
        "false-user-isolation": raw.replace('"user_isolation":false', '"user_isolation":true'),
        "false-scheduler": raw.replace('"preemptive_scheduler":false', '"preemptive_scheduler":true'),
    }
    for name, invalid in cases.items():
        try:
            verify_transcript(invalid, original["build"], original["nonce"], original["returncode"], False)
        except ValueError:
            rejected.append(name)
        else:
            raise ValueError("invalid evidence admitted: " + name)
    image = out / "normal/phikernel.img"
    saved = image.read_bytes()
    corrupted = bytearray(saved)
    corrupted[-1] ^= 1
    image.write_bytes(corrupted)
    try:
        try:
            verify_artifacts(out / "normal")
        except ValueError:
            rejected.append("corrupted-image-before-execution")
        else:
            raise ValueError("corrupt image admitted")
    finally:
        image.write_bytes(saved)
    summary = {
        "schema": "phikernel.native.suite.v1", "status": "PASS",
        "vm_runs": {k: {field: v[field] for field in ("status", "returncode", "serial_sha256", "nonce")}
                    for k, v in results.items()},
        "negative_rejections": rejected, "commit": original["build"]["commit"],
        "source_sha256": original["build"]["source_sha256"], "dirty": original["build"]["dirty"],
        "phase01": "EMULATION_VERIFIED", "phase02": "IN_PROGRESS", "phase03": "IN_PROGRESS",
        "hardware_qualified": False, "release_qualified": False, "authority": "NONE",
    }
    (out / "suite.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--qemu", default=os.environ.get("QEMU", "qemu-system-x86_64"))
    parser.add_argument("--ovmf-code", required=True, type=Path)
    parser.add_argument("--ovmf-vars", required=True, type=Path)
    parser.add_argument("--require-clean", action="store_true")
    args = parser.parse_args()
    print(json.dumps(suite(args.out, args.qemu, args.ovmf_code, args.ovmf_vars, args.require_clean), indent=2))
