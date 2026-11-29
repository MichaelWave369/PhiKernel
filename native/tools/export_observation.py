"""Export normalized, authority-free metadata from an exact local VM receipt."""
import argparse
import json
from pathlib import Path

from build import REPO, run, source_files
from contracts import OBSERVATIONS, OBSERVATIONS_R02, R02_LIMITS, R02_PROFILE, strict_json, validate_observation
from run import digest, verify_artifacts, verify_transcript


def export(build_dir: Path, execution_dir: Path) -> dict:
    build = verify_artifacts(build_dir)
    record = strict_json((execution_dir / "execution.json").read_text())
    if record.get("kind") != "QEMU_TCG_EXECUTION" or record.get("status") != "PASS" or record.get("build") != build:
        raise ValueError("matching actual execution receipt required")
    if build["dirty"] is not False or build["commit"] != run(["git", "rev-parse", "HEAD"], cwd=REPO):
        raise ValueError("exact clean current source commit required")
    if build["source_files"] != source_files():
        raise ValueError("native source has changed")
    serial = execution_dir / "serial.log"
    if digest(serial) != record.get("serial_sha256"):
        raise ValueError("serial log hash mismatch")
    verify_transcript(serial.read_text(), build, record["nonce"], record["returncode"], record["timed_out"])
    if build["mode"] not in {"normal", "r02"}:
        raise ValueError("successful normal or R0.2 process-reference boot required")
    r02 = build["mode"] == "r02"
    value = {"schema": "phikernel.native.observation.v2" if r02 else "phikernel.native.observation.v1", "repository": "MichaelWave369/PhiKernel",
             "commit": build["commit"], "source_sha256": build["source_sha256"],
             "image_sha256": build["image_sha256"], "serial_sha256": record["serial_sha256"],
             "firmware_code_sha256": record["firmware_code_sha256"],
             "execution_kind": "QEMU_TCG_EXECUTION", "reported_status": "EMULATION_VERIFIED",
             "authority": "NONE", "grants": [], "observations": dict(OBSERVATIONS_R02 if r02 else OBSERVATIONS)}
    if r02:
        value.update(reference_profile=R02_PROFILE,limits=dict(R02_LIMITS))
    return validate_observation(value)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--execution", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise ValueError("refusing to replace existing observation")
    result = export(args.build, args.execution)
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print("Normalized observation exported; authority NONE; no attestation or permission.")
