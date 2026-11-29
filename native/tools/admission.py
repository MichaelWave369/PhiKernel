"""Offline contribution evidence gate; never submits, merges or grants execution."""
import argparse
import json
from pathlib import Path

from build import REPO, run
from contracts import admit_candidate, strict_json
from export_observation import export

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", type=Path, required=True)
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--prior-ledger", type=Path, required=True)
    args = parser.parse_args()
    suite = strict_json((args.suite / "suite.json").read_text())
    # Re-read actual normal artifact bytes/logs and bind them to this checkout.
    observation = export(args.suite / "normal", args.suite / "normal-run")
    if observation["commit"] != suite.get("commit") or observation["source_sha256"] != suite.get("source_sha256"):
        raise ValueError("suite source identity mismatch")
    for name, expected in suite["vm_runs"].items():
        execution = args.suite / (name + "-run")
        # cold-restart has a separate run directory and shares the normal build.
        record = strict_json((execution / "execution.json").read_text())
        if record.get("status") != "PASS" or record.get("serial_sha256") != expected.get("serial_sha256"):
            raise ValueError("suite run record mismatch")
        from run import digest, verify_artifacts, verify_transcript
        manifest = verify_artifacts(args.suite / ("normal" if name == "cold-restart" else name))
        if manifest != record.get("build") or manifest["commit"] != suite["commit"] or manifest["source_sha256"] != suite["source_sha256"]:
            raise ValueError("suite run source mismatch")
        serial = execution / "serial.log"
        if digest(serial) != record["serial_sha256"]:
            raise ValueError("suite run log changed")
        verify_transcript(serial.read_text(), manifest, record["nonce"], record["returncode"], record["timed_out"])
    prior = strict_json(args.prior_ledger.read_text())
    if type(prior) is not list or any(type(p) is not str or len(p) != 64 for p in prior):
        raise ValueError("invalid prior fingerprint ledger")
    if suite["commit"] != run(["git", "rev-parse", "HEAD"], cwd=REPO):
        raise ValueError("suite is from another commit")
    receipt = admit_candidate(strict_json(args.request.read_text()), suite, prior)
    print(json.dumps(receipt, indent=2))
