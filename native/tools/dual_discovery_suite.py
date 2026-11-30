"""Two actual PCI functions, expanded scheduler, secondary still denied.

Preserves the original 53 VM gates. Neither the guest NIC nor its isolated
socket peer is used to claim network service qualification.
"""
import argparse
import json
from pathlib import Path
from build import build
from r03_run import execute, new_disk, disposable

def qualify(out: Path, tools: dict, *, grant: bool = False) -> dict:
    out = disposable(out, True)
    out.mkdir(parents=True, exist_ok=False)
    manifest = build(out / "dual", "r03-dual-grant" if grant else "r03-dual-discovery", True, True)
    records = []
    for case in ("format", "dma-fault"):
        receipt = execute(out / "dual", out / (case + "-run"),
                          new_disk(out / (case + ".img")), case, **tools)
        records.append({k: receipt[k] for k in ("case", "status", "nonce", "serial_sha256", "disk_after_sha256")})
        print(json.dumps(records[-1]), flush=True)
    result = {
        "schema": "phikernel.native.dual-grant.v1" if grant else "phikernel.native.dual-discovery.v1",
        "status": "EMULATION_VERIFIED",
        "source_commit": manifest["commit"],
        "source_sha256": manifest["source_sha256"],
        "image_sha256": manifest["image_sha256"],
        "executions": records,
        "scheduler_slots": 10,
        "secondary_driver_admitted": False,
        "secondary_tables_qualified": grant,
        "simultaneous_io_qualified": False,
        "hardware_qualified": False,
        "release_qualified": False,
    }
    (out / "suite.json").write_text(json.dumps(result, indent=2) + "\n")
    return result

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("out", "qemu", "ovmf-code", "ovmf-vars", "qemu-data"):
        p.add_argument("--" + name, type=Path, required=True)
    p.add_argument("--grant", action="store_true")
    a = p.parse_args()
    qualify(a.out, {"qemu": a.qemu.resolve(), "code": a.ovmf_code.resolve(),
                    "variables": a.ovmf_vars.resolve(), "data": a.qemu_data.resolve()}, grant=a.grant)
