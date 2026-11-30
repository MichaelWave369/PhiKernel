"""Two actual PCI functions, expanded scheduler, secondary still denied.

Preserves the original 53 VM gates. Neither the guest NIC nor its isolated
socket peer is used to claim network service qualification.
"""
import argparse
import json
from pathlib import Path
from build import build
from r03_run import execute, new_disk, disposable

def qualify(out: Path, tools: dict, *, grant: bool = False, active: bool = False, exchange: bool = False, service: bool = False, nic_retire: bool = False, nic_dma_retire: bool = False, nic_restart: bool = False, nic_dma_restart: bool = False) -> dict:
    out = disposable(out, True)
    out.mkdir(parents=True, exist_ok=False)
    if nic_dma_restart and (nic_dma_retire or nic_restart or nic_retire):
        raise ValueError("mixed secondary fault profiles")
    nic_restart = nic_restart or nic_dma_restart
    nic_retire = nic_retire or nic_dma_retire or nic_restart
    service = service or nic_retire
    active = active or exchange or service
    mode = "r03-dual-nic-dma-restart" if nic_dma_restart else "r03-dual-nic-restart" if nic_restart else "r03-dual-nic-dma-retire" if nic_dma_retire else "r03-dual-nic-retire" if nic_retire else "r03-dual-service" if service else "r03-dual-exchange" if exchange else ("r03-dual-execute" if active else ("r03-dual-grant" if grant else "r03-dual-discovery"))
    manifest = build(out / "dual", mode, True, True)
    records = []
    cases = ("format",) if nic_retire else ("format", "driver-fault", "dma-fault") if service else (("format",) if active else ("format", "dma-fault"))
    for case in cases:
        receipt = execute(out / "dual", out / (case + "-run"),
                          new_disk(out / (case + ".img")), case, **tools)
        records.append({k: receipt[k] for k in ("case", "status", "nonce", "serial_sha256", "disk_after_sha256")})
        print(json.dumps(records[-1]), flush=True)
    result = {
        "schema": "phikernel.native.dual-nic-dma-restart.v1" if nic_dma_restart else "phikernel.native.dual-nic-restart.v1" if nic_restart else "phikernel.native.dual-nic-dma-retire.v1" if nic_dma_retire else "phikernel.native.dual-nic-retire.v1" if nic_retire else "phikernel.native.dual-service.v1" if service else "phikernel.native.dual-exchange.v1" if exchange else ("phikernel.native.dual-execute.v1" if active else ("phikernel.native.dual-grant.v1" if grant else "phikernel.native.dual-discovery.v1")),
        "status": "EMULATION_VERIFIED",
        "source_commit": manifest["commit"],
        "source_sha256": manifest["source_sha256"],
        "image_sha256": manifest["image_sha256"],
        "executions": records,
        "scheduler_slots": 10,
        "secondary_driver_admitted": active,
        "secondary_tables_qualified": grant or active,
        "secondary_tx_qualified": active,
        "secondary_rx_echo_qualified": exchange,
        "dual_ip_service_qualified": service,
        "primary_fault_with_live_peer_qualified": service and not nic_retire,
        "secondary_terminal_fault_with_live_storage_qualified": nic_retire and not nic_restart,
        "secondary_terminal_dma_fault_qualified": nic_dma_retire,
        "secondary_fault_with_live_peer_qualified": nic_restart,
        "secondary_dma_restart_qualified": nic_dma_restart,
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
    group = p.add_mutually_exclusive_group()
    group.add_argument("--grant", action="store_true")
    group.add_argument("--active", action="store_true")
    group.add_argument("--exchange", action="store_true")
    group.add_argument("--service", action="store_true")
    group.add_argument("--nic-retire", action="store_true")
    group.add_argument("--nic-dma-retire", action="store_true")
    group.add_argument("--nic-restart", action="store_true")
    group.add_argument("--nic-dma-restart", action="store_true")
    a = p.parse_args()
    qualify(a.out, {"qemu": a.qemu.resolve(), "code": a.ovmf_code.resolve(),
                    "variables": a.ovmf_vars.resolve(), "data": a.qemu_data.resolve()}, grant=a.grant, active=a.active, exchange=a.exchange, service=a.service, nic_retire=a.nic_retire, nic_dma_retire=a.nic_dma_retire, nic_restart=a.nic_restart, nic_dma_restart=a.nic_dma_restart)
