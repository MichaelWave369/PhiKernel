"""Actual native Ethernet/ARP/IPv4/UDP and isolated-driver acceptance executions."""

import argparse
import json
from pathlib import Path
from build import build
from network_run import execute
from network_verify import CASES
from r03_run import disposable


def qualify(out: Path, tools: dict, *, require_clean=True) -> dict:
    out = disposable(out, True)
    out.mkdir(parents=True, exist_ok=False)
    manifest = build(out / "network", "r03-network", True, require_clean)
    records = []
    for case in CASES:
        r = execute(out / "network", out / (case + "-run"), case, **tools)
        row = {
            k: r[k] for k in ["case", "status", "nonce", "serial_sha256", "wire_sha256"]
        }
        row["execution"] = case + "-run/execution.json"
        records.append(row)
        print(json.dumps(row), flush=True)
    result = {
        "schema": "phikernel.native.network.suite.v1",
        "status": "EMULATION_VERIFIED" if require_clean else "DEVELOPMENT_VM_VERIFIED",
        "source_commit": manifest["commit"],
        "source_sha256": manifest["source_sha256"],
        "efi_sha256": manifest["efi_sha256"],
        "image_sha256": manifest["image_sha256"],
        "executions": records,
        "prior_forty_nine_vm_cases_required": True,
        "network_scope": "ONE_DEVICE_STATIC_IPV4_UDP_REFERENCE",
        "peer_scope": "LOCAL_TEST_INPUTS_AND_RAW_QEMU_OUTPUT",
        "external_network_used": False,
        "simultaneous_storage_and_network_qualified": False,
        "tcp_dns_dhcp_qualified": False,
        "graphics_input_qualified": False,
        "physical_hardware_qualified": False,
        "release_qualified": False,
    }
    (out / "suite.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--development-dirty", action="store_true")
    for name in ["qemu", "ovmf-code", "ovmf-vars", "qemu-data"]:
        p.add_argument("--" + name, type=Path, required=True)
    a = p.parse_args()
    qualify(
        a.out,
        {
            "qemu": a.qemu.resolve(),
            "code": a.ovmf_code.resolve(),
            "variables": a.ovmf_vars.resolve(),
            "data": a.qemu_data.resolve(),
        },
        require_clean=not a.development_dirty,
    )
