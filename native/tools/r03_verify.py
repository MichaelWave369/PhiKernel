"""Closed R0.3 execution contract, with CPU identity and resource replay.

The trusted host, compiler and VM are explicit assumptions. User reports alone
do not establish privilege transitions, IOMMU containment or disk persistence.
"""

from collections import Counter
from contracts import strict_json

CASES = {
    "format": 1,
    "restart": 2,
    "interrupt": 3,
    "recover": 4,
    "corrupt": 5,
    "driver-fault": 6,
    "dma-fault": 7,
    "recovery": 8,
    "update": 9,
    "rollback": 10,
    "rollback-replay": 11,
    "rollback-wrong-nonce": 12,
    "disk-rollback": 13,
}
# i=integer (never bool), b=boolean, s=string. Unknown fields/events fail closed.
FIELDS = {
    "boot": "source_sha256:s commit:s mode:s nonce:s",
    "memory_map": "descriptors:i descriptor_size:i descriptor_version:i conventional_pages:i attempt:i",
    "exit_boot_services": "attempt:i status:i",
    "kernel_entry": "firmware_services_available:b linux_present:b",
    "cpu": "long_mode:b nx:b apic:b",
    "owned_context": "gdtr:i tr:i cs:i rsp:i stack_low:i stack_high:i guard_pages:i firmware_stack:b firmware_gdt:b",
    "stack_guard": "address:i error:i ist:i recovered:b",
    "r03_acpi_table": "signature:i address:i bytes:i",
    "r03_dmar_structure": "kind:i bytes:i flags:i segment:i",
    "r03_dmar_scope": "kind:i bytes:i start_bus:i device:i function:i",
    "r03_acpi_dmar": "table:i register_base:i segment:i include_all:b device_scoped:b bdf:i checksum_valid:b",
    "r04_dmar_dual": "register_base:i segment:i include_all:b primary_scoped:b secondary_scoped:b",
    "r03_pci_device": "bdf:i vendor:i device_id:i root_functions:i mmio_pages:i msix_table_private:b",
    "r04_secondary_denied": "stage:i bdf:i vendor:i device_id:i slots:i reset:b bus_master_disabled:b msix_disabled:b context_absent:b irte_absent:b dma_pages:i driver_admitted:b",
    "r04_secondary_stage": "bdf:i slot:i owner:i root:i entry:i pages:i rights:i uid:i epoch:i image_sha256:s manifest_sha256:s signature_verified:b substitution_denied:b tamper_denied:b mmio_mapped:b dma_mapped:b scheduled:b",
    "r04_secondary_stage_release": "owner:i root:i pages_reclaimed:i owner_pages:i scheduled:b",
    "r04_secondary_enabled": "bdf:i owner:i generation:i vector:i dma_pages:i primary_generation:i mmio_mapped:b bus_master_enabled:b",
    "r04_secondary_irq": "vector:i generation:i owner:i tick:i",
    "r04_retired_nic_irq": "vector:i generation:i tick:i",
    "r04_nic_quiet": "vector:i generation:i start_tick:i tick:i quiet_ticks:i drained:i pba_clear:b pending:b in_service:b",
    "r04_nic_restart": "generation:i fresh_pid:i preauthorized_budget:i old_grants_restored:b primary_preserved:b",
    "r04_nic_dma_fault": "sid:i iova:i reason:i canary_preserved:b",
    "r04_nic_dma_drain": "sid:i generation:i records:i canary_preserved:b",
    "r04_storage_peer": "stage:i driver_pid:i driver_root:i service_pid:i service_root:i generation:i dma_sha256:s dma_pages:i irq_count:i binding_verified:b nic_retired:b",
    "r04_live_peer": "stage:i primary_generation:i primary_live:b nic_pid:i nic_root:i nic_generation:i service_pid:i service_root:i nic_pages:i service_pages:i dma_pages:i dma_sha256:s irq_count:i binding_verified:b",
    "r04_irte_publish": "bdf:i generation:i vector:i index:i token:i queue_drained:b",
    "r04_irte_retire": "bdf:i generation:i vector:i index:i token:i queue_drained:b",
    "r04_secondary_tables": "stage:i primary_generation:i secondary_generation:i owner:i pages:i domain:i irte:i vector:i disjoint:b context_present:b irte_present:b nic_reset:b bus_master_disabled:b scheduled:b",
    "r04_secondary_tables_release": "owner:i pages_reclaimed:i primary_generation:i primary_preserved:b secondary_absent:b",
    "r03_iommu": "register_base:i cap:i ecap:i translation_enabled:b interrupt_remapping:b compatibility_interrupts:b address_bits:i default_deny:b",
    "r03_device_grant": "bdf:i owner:i generation:i dma_pages:i iova:i irq:i iommu:b interrupt_remapping:b",
    "r03_irte_publish": "bdf:i generation:i vector:i index:i token:i queue_drained:b",
    "r03_irte_retire": "bdf:i generation:i vector:i index:i token:i queue_drained:b",
    "r03_process_admit": "slot:i pid:i uid:i root:i entry:i rights:i image_sha256:s signature_verified:b",
    "r03_services_start": "case:i processes:i kernel_handles_files:b kernel_drives_block_queue:b models_privileged:b",
    "r03_dispatch": "previous:i next:i ready_mask:i tick:i reason:s",
    "r03_tick": "slot:i pid:i tick:i runnable_mask:i",
    "r03_wake": "slot:i kind:s tick:i",
    "r03_user_report": "slot:i pid:i code:i a:i b:i cs:i root:i tick:i",
    "r03_block": "slot:i kind:s tick:i",
    "r03_irq": "vector:i generation:i owner:i tick:i",
    "r03_syscall_denied": "slot:i number:i result:i",
    "r03_ipc": "sender:i receiver:i operation:i request:i tick:i",
    "r03_process_finish": "slot:i pid:i state:s reason:s pages_reclaimed:i owner_pages:i cpu_ticks:i tick:i",
    "r03_user_fault": "slot:i pid:i vector:i error:i address:i rip:i cs:i root:i",
    "r03_device_revoke": "bdf:i generation:i dma_pages_reclaimed:i bus_master_disabled:b translations_invalidated:b",
    "r03_driver_restart": "generation:i fresh_pid:i preauthorized_budget:i old_grants_restored:b",
    "r03_retired_irq": "vector:i generation:i tick:i",
    "r03_msix_quiet": "bdf:i generation:i tick:i pba_clear:b function_masked:b",
    "r03_irq_quiet": "vector:i generation:i start_tick:i tick:i quiet_ticks:i drained:i pending:b in_service:b",
    "r03_dma_fault": "sid:i iova:i reason:i canary_preserved:b",
    "r03_dma_fault_drain": "sid:i generation:i records:i canary_preserved:b",
    "r03_accounting": "cpu_ticks:i idle_ticks:i total_ticks:i max_ready_wait:i starvation_bound:i",
    "r03_complete": "case:i ticks:i device_irqs:i driver_restarts:i driver_faults:i baseline_frames:i final_frames:i kernel_canary_preserved:b hardware_qualified:b release_qualified:b",
    "r03_power_cut": "generation:i data_bytes:i commit_written:b authority_restored:b",
    "r03_tpm_command": "command:i response:i bytes:i",
    "r03_tpm_state": "floor:i rollback_usage:i nv_orderly:b disk_independent:b physical_tpm_qualified:b",
    "r03_security_floor": "floor:i counter_readback:b",
    "r03_rollback_consumed": "usage:i floor_unchanged:i readonly:b",
    "r03_rollback_reject": "reason:s floor:i usage:i activated:b",
    "r03_image_activate": "pid:i root:i entry:i epoch:i floor:i uid:i rights:i image_sha256:s signature_verified:b rollback_authorized:b key_scope:s",
    "r03_image_reject": "actor:i reason:s activated:b",
    "panic": "code:s",
}


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


# Match native/r03/src/protocol.rs (not Linux syscall numbering).
DUAL_LOOKUP_SYSCALL = 4
DUAL_DEVICE_SYSCALL = 6

def verify_dual_service_routes(ipc: list[dict], denied: list[dict], result: dict, *, restart: bool = False) -> None:
    nic_pid = 1108 if restart else 108
    allowed = ((102,109),(109,108),(109,nic_pid))
    require(all((e["sender"],e["receiver"]) in allowed
                for e in ipc if e["receiver"] in (108,109,1108) or e["sender"] in (108,109,1108))
            and {48,49,50,52} <= {e["operation"] for e in ipc if (e["sender"],e["receiver"]) == (102,109)}
            and {40,41,42} <= {e["operation"] for e in ipc if (e["sender"],e["receiver"]) == (109,nic_pid)},
            "dual service route evidence missing")
    require(sum(e["slot"] == 2 and e["number"] == DUAL_LOOKUP_SYSCALL and e["result"] == -13
                for e in denied) == 1
            and sum(e["slot"] == 9 and e["number"] == DUAL_LOOKUP_SYSCALL and e["result"] == -13
                    for e in denied) == 2
            and sum(e["slot"] == 9 and e["number"] == DUAL_DEVICE_SYSCALL and e["result"] == -9
                    for e in denied) == 1,
            "dual service lookup/device denial receipts missing")
    storage_ipc = [e for e in ipc if (e["sender"],e["receiver"]) == (102,101)]
    begins = [e for e in storage_ipc if e["operation"] == 16]
    commits = [e for e in storage_ipc if e["operation"] == 17]
    net_ipc = [e for e in ipc if (e["sender"],e["receiver"]) in allowed]
    # Service startup may query device info before the transaction begins.
    workload = [e for e in net_ipc if e["operation"] != 42]
    require(bool(begins) and bool(commits) and bool(workload)
            and begins[0]["seq"] < min(e["seq"] for e in workload)
            and max(e["seq"] for e in workload) < result["seq"] < commits[0]["seq"],
            "network workload not inside filesystem transaction")


def verify_secondary_dma_fault(faults: list[dict], drains: list[dict], before: dict,
                               retired: dict, released: dict, finish: dict, after: dict) -> dict:
    require(len(faults) == len(drains) == 1, "missing unique secondary DMA fault/drain")
    fault, drain = faults[0], drains[0]
    require(fault["sid"] == drain["sid"] == 48 and fault["reason"] != 0
            and 0 < fault["iova"] < (1 << 39) and fault["iova"] % 4096 == 0
            and not 0x10000000 <= fault["iova"] < 0x10020000
            and fault["canary_preserved"] is True and drain["canary_preserved"] is True
            and drain["generation"] == 1 and 1 <= drain["records"] <= 256
            and before["seq"] < fault["seq"] < retired["seq"] < released["seq"]
                < finish["seq"] < drain["seq"] < after["seq"],
            "secondary DMA retirement or fault-drain mismatch")
    return fault


def verify_nic_recovery_wait(blocks: list[dict], wakes: list[dict], requested: dict,
                             recovered: dict, first_completion: dict) -> None:
    block = [e for e in blocks if e["kind"] == "NIC_RECOVERY"]
    wake = [e for e in wakes if e["kind"] == "NIC_RECOVERY"]
    require(len(block) == len(wake) == 1
            and not any(e["kind"] == "NIC_RECOVERY_TIMEOUT" for e in wakes)
            and block[0]["slot"] == wake[0]["slot"] == 2
            and requested["seq"] < block[0]["seq"] < recovered["seq"] < wake[0]["seq"] < first_completion["seq"]
            and block[0]["tick"] == requested["tick"]
            and recovered["tick"] <= wake[0]["tick"]
            and 1 <= wake[0]["tick"] - block[0]["tick"] < 128,
            "secondary recovery wait missing, premature, or expired")


def verify_dma_restart_fence(drain: dict, checkpoint: dict, quiet: dict,
                             retired_irqs: list[dict]) -> None:
    # DMA records must be cleared before the new vector-66 quiet window.
    require(drain["seq"] < checkpoint["seq"] < quiet["seq"]
            and all(checkpoint["seq"] < e["seq"] < quiet["seq"] for e in retired_irqs),
            "secondary DMA retirement not completed before restart fence")


def verify_nic_restart_receipts(quiet: dict, restart: dict, drained: list[dict]) -> None:
    require((quiet["vector"],quiet["generation"]) == (66,1)
            and 1 <= quiet["quiet_ticks"] <= quiet["tick"] - quiet["start_tick"] <= 16
            and quiet["pba_clear"] is True and quiet["pending"] is False and quiet["in_service"] is False
            and quiet["drained"] == len(drained) <= 64
            and all(e["vector"] == 66 and e["generation"] == 1 and quiet["start_tick"] <= e["tick"] < quiet["tick"]
                    and e["seq"] < quiet["seq"] for e in drained)
            and (restart["generation"],restart["fresh_pid"],restart["preauthorized_budget"]) == (2,1108,1)
            and restart["old_grants_restored"] is False and restart["primary_preserved"] is True
            and quiet["seq"] < restart["seq"], "invalid secondary restart fence or budget")


def verify_storage_peer(checks: list[dict], driver: dict, service: dict) -> None:
    require([e["stage"] for e in checks] == [0,1,2], "missing storage peer checkpoints")
    first = checks[0]
    stable = ("driver_pid","driver_root","service_pid","service_root","generation","dma_pages","dma_sha256")
    require(first["driver_pid"] == driver["pid"] == 100
            and first["service_pid"] == service["pid"] == 101
            and first["driver_root"] == driver["root"] and first["service_root"] == service["root"]
            and first["driver_root"] != first["service_root"]
            and first["generation"] == 1 and first["dma_pages"] == 32
            and len(first["dma_sha256"]) == 64
            and all(c in "0123456789abcdef" for c in first["dma_sha256"])
            and all(e["binding_verified"] is True and all(e[k] == first[k] for k in stable) for e in checks)
            and [e["nic_retired"] for e in checks] == [False,True,True]
            and 0 < first["irq_count"] <= checks[1]["irq_count"] < checks[2]["irq_count"],
            "storage identity/authority changed or no post-fault IRQ progress")


def verify_live_peer(checks: list[dict], driver: dict, service: dict) -> None:
    require([e["stage"] for e in checks] == [0,1,2], "missing live peer checkpoints")
    initial = checks[0]
    stable = ("nic_pid","nic_root","nic_generation","service_pid","service_root",
              "nic_pages","service_pages","dma_pages","dma_sha256")
    require(initial["nic_pid"] == driver["pid"] == 108
            and initial["service_pid"] == service["pid"] == 109
            and initial["nic_root"] == driver["root"] and initial["service_root"] == service["root"]
            and initial["nic_root"] != initial["service_root"]
            and initial["nic_generation"] == 1 and initial["dma_pages"] == 32
            and initial["nic_pages"] > 0 and initial["service_pages"] > 0
            and len(initial["dma_sha256"]) == 64
            and all(c in "0123456789abcdef" for c in initial["dma_sha256"])
            and all(e["binding_verified"] is True and all(e[k] == initial[k] for k in stable)
                    for e in checks)
            and [(e["primary_generation"],e["primary_live"]) for e in checks] ==
                [(1,True),(1,False),(2,True)]
            and 0 <= initial["irq_count"] <= checks[1]["irq_count"] <= checks[2]["irq_count"],
            "live peer identity or hardware ownership changed")


def verify_secondary_stage(stage: dict, release: dict, expected: dict | None, *, active: bool = False) -> None:
    require(
        expected is not None
        and (stage["bdf"], stage["slot"], stage["owner"], stage["rights"],
             stage["uid"], stage["epoch"]) == (48, 8, 108, 71, 0, 1)
        and expected["rights"] == 71 and expected["uid"] == 0
        and stage["image_sha256"] == expected["image_sha256"]
        and stage["manifest_sha256"] == expected["manifest_sha256"]
        and stage["root"] > 0 and stage["root"] % 4096 == 0
        and 0x401000 <= stage["entry"] < 0xB00000
        and 0 < stage["pages"] <= 2048
        and all(stage[k] is True for k in ("signature_verified", "substitution_denied", "tamper_denied"))
        and all(stage[k] is False for k in ("mmio_mapped", "dma_mapped", "scheduled")),
        "invalid secondary signed staging receipt",
    )
    require(
        release["owner"] == stage["owner"] and release["root"] == stage["root"]
        and stage["pages"] <= release["pages_reclaimed"] <= stage["pages"] + (8 if active else 0)
        and release["owner_pages"] == 0
        and release["scheduled"] is active and stage["seq"] < release["seq"],
        "invalid secondary staging reclamation",
    )


def verify(
    raw: str,
    manifest: dict,
    nonce: str,
    case: str,
    returncode: int,
    timed_out: bool,
    *,
    boot_profile: str | None = None,
    network_profile: bool = False,
    require_qi: bool = False,
    dual_discovery: bool = False,
    require_secondary_stage: bool = False,
) -> list[dict]:
    require(
        type(network_profile) is bool
        and not (network_profile and boot_profile is not None),
        "mixed or invalid native service profiles",
    )
    case_numbers = (
        {"network": 1, "network-no-peer": 2, "driver-fault": 6, "dma-fault": 7}
        if network_profile
        else CASES
    )
    profiles = {"normal", "installer", "install-cut", "recovery", "rollback"}
    require(
        boot_profile is None or boot_profile in profiles, "unknown boot-chain profile"
    )
    modes = (
        ("r03", "r03-recovery")
        if boot_profile is None
        else (
            ("r03-boot-recovery",)
            if boot_profile == "recovery"
            else ("r03-kernel-v1", "r03-kernel-v2")
        )
    )
    if network_profile:
        modes = ("r03-network",)
    if dual_discovery:
        require(not network_profile and boot_profile is None and (case in ("format", "dma-fault") or (manifest["mode"] == "r03-dual-service" and case == "driver-fault")) and require_qi,
                "invalid dual discovery profile")
        modes = ("r03-dual-discovery", "r03-dual-grant", "r03-dual-execute", "r03-dual-exchange", "r03-dual-service", "r03-dual-nic-retire", "r03-dual-nic-dma-retire", "r03-dual-nic-restart", "r03-dual-nic-dma-restart")
    require(
        case in case_numbers and manifest["mode"] in modes,
        "wrong reference case",
    )
    require(
        not timed_out and len(raw) <= 16 * 1024 * 1024,
        "timeout or unbounded transcript",
    )
    descriptions = dict(FIELDS)
    if boot_profile is not None:
        descriptions["boot_context"] = (
            "epoch:i floor:i readonly:b purpose:i copied_before_handoff:b"
        )
    if boot_profile == "install-cut":
        descriptions["kernel_install_cut"] = (
            "committed_parts:i manifest_published:b authority_restored:b"
        )
    events = []
    for line in raw.splitlines():
        if not line.startswith("PHI "):
            continue
        event = strict_json(line[4:])
        require(type(event) is dict, "invalid event object")
        name = event.get("event")
        require(type(name) is str and name in descriptions, "unknown native event")
        description = descriptions[name]
        if name == "r03_image_reject" and event.get("reason") == "ROLLBACK_FLOOR":
            description += " epoch:i floor:i"
        fields = dict(item.split(":") for item in description.split())
        fields.update(schema="i", seq="i", event="s")
        require(set(event) == set(fields), "event fields differ: " + name)
        require(
            all(
                type(event[key]) is {"i": int, "b": bool, "s": str}[kind]
                for key, kind in fields.items()
            ),
            "event type differs",
        )
        require(
            event["schema"] == 1 and event["seq"] == len(events),
            "nonconsecutive native event",
        )
        require(len(events) < 100000, "too many native events")
        events.append(event)
    require(bool(events) and events[0]["event"] == "boot", "no native boot")
    first = events[0]
    require(
        all(
            first[k] == v
            for k, v in (
                ("commit", manifest["commit"]),
                ("source_sha256", manifest["source_sha256"]),
                ("mode", manifest["mode"]),
                ("nonce", nonce),
            )
        ),
        "source/image/challenge identity mismatch",
    )
    by_name = {}
    for event in events:
        by_name.setdefault(event["event"], []).append(event)

    def one(name):
        result = by_name.get(name, [])
        require(len(result) == 1, "missing or duplicate " + name)
        return result[0]

    require(one("exit_boot_services")["status"] == 0, "firmware handoff failed")
    require(
        one("kernel_entry")["firmware_services_available"] is False
        and one("kernel_entry")["linux_present"] is False,
        "wrong substrate",
    )
    require(
        all(one("cpu")[key] is True for key in ("long_mode", "nx", "apic")),
        "missing CPU features",
    )
    context = one("owned_context")
    require(
        context["cs"] == 8
        and context["tr"] == 40
        and context["guard_pages"] == 8
        and context["firmware_gdt"] is False
        and context["firmware_stack"] is False
        and context["stack_low"] <= context["rsp"] < context["stack_high"],
        "unowned architectural context",
    )
    guards = by_name.get("stack_guard", [])
    require(
        len(guards) == 8
        and len({e["address"] for e in guards}) == 8
        and all(e["error"] == 0 and e["recovered"] is True for e in guards),
        "missing actual stack guard faults",
    )
    iommu = one("r03_iommu")
    require(
        iommu["translation_enabled"] is True
        and iommu["interrupt_remapping"] is True
        and iommu["default_deny"] is True
        and iommu["compatibility_interrupts"] is False
        and iommu["address_bits"] == 39,
        "DMA/interrupt remapping absent",
    )
    device = one("r03_pci_device")
    require(
        (device["bdf"], device["vendor"], device["device_id"], device["mmio_pages"])
        == (40, 6900, 4161 if network_profile else 4162, 4)
        and device["msix_table_private"] is True,
        "wrong isolated device",
    )
    exchange = manifest["mode"] == "r03-dual-exchange"
    nic_restart = manifest["mode"] in ("r03-dual-nic-restart", "r03-dual-nic-dma-restart")
    nic_dma_retire = manifest["mode"] in ("r03-dual-nic-dma-retire", "r03-dual-nic-dma-restart")
    nic_retire = manifest["mode"] in ("r03-dual-nic-retire", "r03-dual-nic-dma-retire", "r03-dual-nic-restart", "r03-dual-nic-dma-restart")
    service = manifest["mode"] in ("r03-dual-service", "r03-dual-nic-retire", "r03-dual-nic-dma-retire", "r03-dual-nic-restart", "r03-dual-nic-dma-restart")
    require(not nic_retire or case == "format", "wrong secondary fault case")
    active_nic = manifest["mode"] in ("r03-dual-execute", "r03-dual-exchange", "r03-dual-service", "r03-dual-nic-retire", "r03-dual-nic-dma-retire", "r03-dual-nic-restart", "r03-dual-nic-dma-restart")
    live_fault = service and case in ("driver-fault", "dma-fault")
    require(not active_nic or case == "format" or live_fault, "wrong secondary execution case")
    secondary = by_name.get("r04_secondary_denied", [])
    if dual_discovery:
        require(len(secondary) == 2 and [e["stage"] for e in secondary] == [0, 1],
                "missing secondary denial checkpoints")
        dmar = one("r03_acpi_dmar")
        coverage = one("r04_dmar_dual")
        structures = [e for e in by_name.get("r03_dmar_structure", []) if e["kind"] == 0]
        require(len(structures) == 1, "dual reference requires a single DRHD")
        unit = structures[0]
        scopes = [e for e in by_name.get("r03_dmar_scope", [])
                  if unit["seq"] < e["seq"] < dmar["seq"]]
        endpoints = [(e["start_bus"], e["device"], e["function"]) for e in scopes
                     if e["kind"] == 1 and e["bytes"] == 8]
        primary, secondary_scope = endpoints.count((0, 5, 0)), endpoints.count((0, 6, 0))
        require(
            unit["segment"] == dmar["segment"] == coverage["segment"] == 0
            and dmar["register_base"] == coverage["register_base"] == iommu["register_base"]
            and dmar["checksum_valid"] is True and dmar["bdf"] == 40
            and unit["flags"] in (0, 1)
            and coverage["include_all"] is dmar["include_all"] is bool(unit["flags"] & 1)
            and primary <= 1 and secondary_scope <= 1
            and coverage["primary_scoped"] is dmar["device_scoped"] is bool(primary)
            and coverage["secondary_scoped"] is bool(secondary_scope)
            and (coverage["include_all"] or (primary == secondary_scope == 1))
            and unit["seq"] < dmar["seq"] < coverage["seq"] < iommu["seq"],
            "dual topology lacks exact same-unit DMAR coverage",
        )
        require(all(e["bdf"] == 48 and e["vendor"] == 6900 and e["device_id"] == 4161
                    and e["slots"] == 10 and e["dma_pages"] == 0 and e["driver_admitted"] is False
                    and all(e[k] is True for k in ("reset", "bus_master_disabled", "msix_disabled", "context_absent", "irte_absent"))
                    for e in secondary), "secondary requester authority leaked")
        require(iommu["seq"] < secondary[0]["seq"] < one("r03_services_start")["seq"]
                and secondary[0]["seq"] < min(e["seq"] for e in by_name["r03_device_grant"])
                and max(e["seq"] for e in by_name["r03_device_revoke"]) < secondary[1]["seq"] < one("r03_complete")["seq"],
                "secondary denial checkpoint order")
    else:
        require(not secondary and not by_name.get("r04_dmar_dual"), "unexpected dual topology evidence")
    if require_secondary_stage or by_name.get("r04_secondary_stage") or by_name.get("r04_secondary_stage_release"):
        require(dual_discovery, "secondary staging outside dual discovery")
        stage = one("r04_secondary_stage")
        releases = by_name.get("r04_secondary_stage_release", [])
        require(len(releases) == (2 if nic_restart else 1), "wrong secondary stage release count")
        release = releases[0]
        expected = manifest["native_services"].get("secondarydriver")
        verify_secondary_stage(stage, release, expected, active=active_nic)
        admits = by_name.get("r03_process_admit", [])
        finishes = by_name.get("r03_process_finish", [])
        require(bool(admits) and bool(finishes)
                and all((active_nic and e["slot"] == 8 and e["pid"] == stage["owner"] and e["root"] == stage["root"])
                        or ((e["slot"] < 8 or (service and e["slot"] == 9)) and e["pid"] != stage["owner"] and e["root"] != stage["root"])
                        for e in admits if e["seq"] < release["seq"])
                and all((active_nic and e["slot"] == 8 and e["pid"] == stage["owner"])
                        or (nic_restart and e["slot"] == 8 and e["pid"] == 1108)
                        or ((e["slot"] < 8 or (service and e["slot"] == 9)) and e["pid"] != stage["owner"]) for e in finishes)
                and all(e["root"] != stage["root"] for e in by_name.get("r03_image_activate", []))
                and secondary[0]["seq"] < min(e["seq"] for e in by_name["r03_device_grant"])
                < stage["seq"] < one("r03_services_start")["seq"]
                and (active_nic or max(e["seq"] for e in finishes) < release["seq"])
                and release["seq"] < secondary[1]["seq"],
                "secondary staging overlaps live authority or has invalid lifetime")
    grant_profile = manifest["mode"] == "r03-dual-grant" or active_nic
    table_checks = by_name.get("r04_secondary_tables", [])
    if grant_profile:
        require(dual_discovery and require_secondary_stage, "grant profile requires staging")
        pubs, retires, table_releases = (by_name.get(k, []) for k in
            ("r04_irte_publish","r04_irte_retire","r04_secondary_tables_release"))
        require(len(pubs) == len(retires) == len(table_releases) == (2 if nic_restart else 1),
                "wrong secondary hardware lifecycle count")
        published, retired, released = pubs[0], retires[0], table_releases[0]
        checks = [0] if active_nic else ([0, 1, 2] if case == "dma-fault" else [0, 2])
        require([e["stage"] for e in table_checks] == checks, "missing concurrent table checks")
        for e in table_checks:
            require((e["primary_generation"], e["secondary_generation"], e["owner"], e["pages"],
                     e["domain"], e["irte"], e["vector"]) ==
                    (1 if e["stage"] == 0 or case == "format" else 2, 1, 901, 32, 2, 1, 66)
                    and all(e[k] is True for k in ("disjoint", "context_present", "irte_present",
                                                   "nic_reset", "bus_master_disabled"))
                    and e["scheduled"] is False, "invalid dual table readback")
        for e in (published, retired):
            require((e["bdf"], e["generation"], e["vector"], e["index"]) == (48, 1, 66, 1)
                    and e["queue_drained"] is True, "wrong secondary interrupt entry")
        require((released["owner"], released["pages_reclaimed"], released["primary_generation"]) ==
                (901, 32, 2 if case in ("driver-fault", "dma-fault") else 1)
                and released["primary_preserved"] is True and released["secondary_absent"] is True,
                "secondary table reclamation failed")
        grants_for_tables = by_name["r03_device_grant"]
        revokes_for_tables = by_name["r03_device_revoke"]
        require(one("r04_secondary_stage")["seq"] < published["seq"] < table_checks[0]["seq"]
                < one("r03_services_start")["seq"]
                and table_checks[-1]["seq"] < retired["seq"] < released["seq"]
                < revokes_for_tables[-1]["seq"]
                and (active_nic or revokes_for_tables[-1]["seq"] < one("r04_secondary_stage_release")["seq"]),
                "wrong dual table lifecycle order")
        if case == "dma-fault" and not active_nic:
            require(revokes_for_tables[0]["seq"] < grants_for_tables[1]["seq"] <
                    table_checks[1]["seq"] < one("r03_driver_restart")["seq"] < table_checks[-1]["seq"],
                    "secondary tables not preserved across primary restart")
    else:
        require(not table_checks and not any(by_name.get(k) for k in
                ("r04_irte_publish", "r04_irte_retire", "r04_secondary_tables_release")),
                "unexpected secondary table authority")
    if active_nic:
        enables = by_name.get("r04_secondary_enabled", [])
        require(len(enables) == (2 if nic_restart else 1), "wrong secondary enable count")
        enabled = enables[0]
        stage = one("r04_secondary_stage")
        finish = [e for e in by_name.get("r03_process_finish", []) if e["slot"] == 8]
        admit = [e for e in by_name.get("r03_process_admit", []) if e["slot"] == 8]
        irqs = by_name.get("r04_secondary_irq", [])
        tx = [e for e in by_name.get("r03_user_report", []) if e["slot"] == 8 and e["code"] == 0x4e0]
        completions = [e for e in by_name.get("r03_user_report", []) if e["slot"] == 8 and e["code"] == 0x403]
        ready = [e for e in by_name.get("r03_user_report", []) if e["slot"] == 8 and e["code"] == 0x402]
        require(len(admit) == len(finish) == len(ready) == (2 if nic_restart else 1) and bool(irqs)
                and (not tx and len(completions) >= 4 if service else
                     len(tx) == 1 and len(completions) == (3 if exchange else 1)),
                "missing actual secondary execution/IRQ")
        require((enabled["bdf"], enabled["owner"], enabled["generation"], enabled["vector"],
                 enabled["dma_pages"], enabled["primary_generation"]) == (48,108,1,66,32,1)
                and enabled["mmio_mapped"] is True and enabled["bus_master_enabled"] is True
                and table_checks[0]["seq"] < enabled["seq"] < admit[0]["seq"]
                and admit[0]["root"] == stage["root"] and admit[0]["entry"] == stage["entry"]
                and ready[0]["a"] == 1 and ready[0]["b"] == 2
                and completions[0]["a"] == 1 and completions[0]["b"] == 0
                and (nic_restart or admit[0]["seq"] < ready[0]["seq"] < completions[0]["seq"] < retired["seq"])
                and (service or (tx[0]["a"] == (int(nonce[:8],16) & 0x3fffffff) and tx[0]["b"] == 60
                    and completions[0]["seq"] < tx[0]["seq"] < retired["seq"]))
                and all(e["vector"] == 66 and any(e["generation"] == j+1 and e["owner"] == a["pid"]
                        and a["seq"] < e["seq"] < retires[j]["seq"] for j,a in enumerate(admit)) for e in irqs)
                and released["seq"] < finish[0]["seq"] < release["seq"]
                < revokes_for_tables[-1]["seq"]
                and finish[0]["pages_reclaimed"] == release["pages_reclaimed"]
                and finish[0]["state"] == ("FAULTED" if nic_retire else "TERMINATED"),
                "secondary execution authority or teardown mismatch")
        rx = [e for e in by_name.get("r03_user_report", []) if e["slot"] == 8 and e["code"] == 0x4e1]
        echo = [e for e in by_name.get("r03_user_report", []) if e["slot"] == 8 and e["code"] == 0x4e2]
        if exchange:
            require(len(rx) == len(echo) == 1
                    and [(e["a"], e["b"]) for e in completions] == [(1,0),(1,1),(2,1)]
                    and tx[0]["seq"] < completions[1]["seq"] < rx[0]["seq"]
                    < completions[2]["seq"] < echo[0]["seq"] < retired["seq"]
                    and (rx[0]["a"],rx[0]["b"]) == (echo[0]["a"],echo[0]["b"])
                    and len(irqs) >= 2,
                    "secondary RX/echo completion sequence absent")
        else:
            require(not rx and not echo, "unexpected secondary exchange reports")
    else:
        require(not by_name.get("r04_secondary_enabled") and not by_name.get("r04_secondary_irq"),
                "unexpected secondary execution")
    if service:
        reports_all = by_name.get("r03_user_report", [])
        def report(slot, code):
            matches = [e for e in reports_all if e["slot"] == slot and e["code"] == code]
            require(len(matches) == 1, "missing exact dual service report")
            return matches[0]
        admitted = [e for e in by_name["r03_process_admit"] if e["slot"] == 9]
        ended = [e for e in by_name["r03_process_finish"] if e["slot"] == 9]
        sr, result, clean = report(9,0x420), report(2,0x4e3), report(9,0x426)
        require(len(admitted) == len(ended) == 1 and admitted[0]["pid"] == 109
                and admitted[0]["rights"] == 2112 and admitted[0]["uid"] == 0
                and (result["a"],result["b"]) == (48,48)
                and clean["a"] == 102 and clean["b"] >= 384
                and admitted[0]["seq"] < sr["seq"] < result["seq"] < report(2,0x330)["seq"]
                < clean["seq"] < ended[0]["seq"] and ended[0]["state"] == "TERMINATED"
                and any(e["slot"] == 9 and e["code"] == 0x427 and e["a"] == 2 and e["b"] == 2 for e in reports_all)
                and any(e["slot"] == 9 and e["code"] == 0x421 and e["a"] >= 7 and e["b"] == 2 for e in reports_all),
                "network service result or reclamation absent")
        verify_dual_service_routes(by_name.get("r03_ipc", []),
                                   by_name.get("r03_syscall_denied", []), result, restart=nic_restart)
    peer_checks = by_name.get("r04_live_peer", [])
    if live_fault:
        driver_admit = [e for e in by_name["r03_process_admit"] if e["slot"] == 8]
        service_admit = [e for e in by_name["r03_process_admit"] if e["slot"] == 9]
        require(len(driver_admit) == len(service_admit) == 1, "peer was re-admitted")
        peer_result = [e for e in by_name["r03_user_report"] if e["slot"] == 2 and e["code"] == 0x4e3]
        inject = [e for e in by_name["r03_user_report"] if e["slot"] == 0 and e["code"] == 0x3f0]
        require(len(peer_result) == len(inject) == 1 and inject[0]["a"] == 1
                and inject[0]["b"] == (1 if case == "driver-fault" else 2),
                "missing primary fault injection or peer workload")
        verify_live_peer(peer_checks, driver_admit[0], service_admit[0])
        before, revoked_peer, restored = peer_checks
        restart = one("r03_driver_restart")
        require(inject[0]["seq"] < before["seq"] < revokes_for_tables[0]["seq"]
                < revoked_peer["seq"] < grants_for_tables[1]["seq"] < restored["seq"]
                < restart["seq"] < peer_result[0]["seq"] < retired["seq"]
                and any(restored["seq"] < e["seq"] < peer_result[0]["seq"] for e in irqs)
                and any(restored["seq"] < e["seq"] < peer_result[0]["seq"] for e in completions),
                "no live network progress after independent primary recovery")
        # The existing exact wire/transaction and fault-recovery checks still
        # apply. This does not require traffic inside the short IRQ quarantine.
    else:
        require(not peer_checks, "unexpected live peer fault checkpoints")
    storage_checks = by_name.get("r04_storage_peer", [])
    retired_nic_irqs = by_name.get("r04_retired_nic_irq", [])
    if nic_retire:
        require(not by_name.get("r03_dma_fault") and not by_name.get("r03_dma_fault_drain"),
                "primary DMA fault in secondary-only fault profile")
        primary_driver = [e for e in by_name["r03_process_admit"] if e["slot"] == 0]
        primary_service = [e for e in by_name["r03_process_admit"] if e["slot"] == 1]
        require(len(primary_driver) == len(primary_service) == 1, "storage peer readmitted")
        verify_storage_peer(storage_checks, primary_driver[0], primary_service[0])
        before, after, final = storage_checks
        faults = [e for e in by_name["r03_user_fault"] if e["slot"] == 8]
        injections = [e for e in by_name["r03_user_report"] if e["slot"] == 8 and e["code"] == 0x4f0]
        commits = [e for e in by_name["r03_ipc"] if (e["sender"],e["receiver"],e["operation"]) == (102,101,17)]
        dma_faults = by_name.get("r04_nic_dma_fault", [])
        dma_drains = by_name.get("r04_nic_dma_drain", [])
        if nic_dma_retire:
            require(not faults, "CPU fault substituted for secondary DMA fault")
            fault = verify_secondary_dma_fault(dma_faults, dma_drains, before, retired, released,
                                               finish[0], after)
        else:
            require(len(faults) == 1 and not dma_faults and not dma_drains,
                    "incorrect secondary CPU fault receipt")
            fault = faults[0]
        require(len(injections) == 1 and bool(commits)
                and (injections[0]["a"],injections[0]["b"]) == (1,2 if nic_dma_retire else 1)
                and finish[0]["reason"] == ("SECONDARY_DMA_FAULT" if nic_dma_retire else "SECONDARY_CPU_FAULT")
                and (nic_restart or result["seq"] < injections[0]["seq"])
                and injections[0]["seq"] < before["seq"] < fault["seq"]
                < retired["seq"] < released["seq"] < finish[0]["seq"] < after["seq"]
                < commits[0]["seq"] < final["seq"] < revokes_for_tables[-1]["seq"]
                and len(grants_for_tables) == len(revokes_for_tables) == 1
                and any(after["seq"] < e["seq"] < final["seq"] for e in by_name.get("r03_irq", []))
                and len(retired_nic_irqs) <= 64
                and all(e["vector"] == 66 and e["generation"] == 1
                        and after["seq"] < e["seq"] < final["seq"] for e in retired_nic_irqs),
                "NIC fault not contained before actual continued storage commit")
        if nic_restart:
            quiet, restart = one("r04_nic_quiet"), one("r04_nic_restart")
            requested, recovered = report(2,0x4e4), report(9,0x4e5)
            denial = by_name.get("r03_syscall_denied", [])
            verify_nic_restart_receipts(quiet,restart,retired_nic_irqs)
            if nic_dma_retire:
                verify_dma_restart_fence(dma_drains[0], after, quiet, retired_nic_irqs)
            verify_nic_recovery_wait(by_name.get("r03_block", []), by_name.get("r03_wake", []),
                                     requested,recovered,completions[0])
            require((requested["a"],requested["b"],recovered["a"],recovered["b"]) == (1,0,2,1)
                    and (admit[0]["pid"],admit[1]["pid"],finish[1]["pid"],finish[1]["state"]) == (108,1108,1108,"TERMINATED")
                    and (enables[1]["bdf"],enables[1]["owner"],enables[1]["generation"],enables[1]["vector"],
                         enables[1]["dma_pages"],enables[1]["primary_generation"]) == (48,1108,2,66,32,1)
                    and enables[1]["mmio_mapped"] is True and enables[1]["bus_master_enabled"] is True
                    and all((e["bdf"],e["generation"],e["vector"],e["index"]) == (48,2,66,1)
                            and e["queue_drained"] is True for e in (pubs[1],retires[1]))
                    and (table_releases[1]["owner"],table_releases[1]["pages_reclaimed"],table_releases[1]["primary_generation"]) == (901,32,1)
                    and table_releases[1]["primary_preserved"] is True and table_releases[1]["secondary_absent"] is True
                    and releases[1]["owner"] == 1108 and releases[1]["root"] == admit[1]["root"]
                    and releases[1]["pages_reclaimed"] == finish[1]["pages_reclaimed"]
                    and releases[1]["owner_pages"] == 0 and releases[1]["scheduled"] is True
                    and (ready[1]["pid"],ready[1]["a"],ready[1]["b"]) == (1108,2,2)
                    and sr["seq"] < requested["seq"] < injections[0]["seq"]
                    and any(e["sender"] == 102 and e["receiver"] == 101 and e["operation"] == 16
                            and e["seq"] < requested["seq"] for e in by_name["r03_ipc"])
                    and after["seq"] < quiet["seq"] < pubs[1]["seq"] < enables[1]["seq"] < admit[1]["seq"]
                    < restart["seq"] < ready[1]["seq"] < recovered["seq"] < completions[0]["seq"] < result["seq"]
                    < commits[0]["seq"] < retires[1]["seq"] < table_releases[1]["seq"] < finish[1]["seq"] < releases[1]["seq"] < final["seq"]
                    and all(e["pid"] == 1108 and ready[1]["seq"] < e["seq"] < retires[1]["seq"] for e in completions)
                    and any(e["generation"] == 2 and recovered["seq"] < e["seq"] < result["seq"] for e in irqs)
                    and any(e["slot"] == 9 and e["number"] == 3 and e["result"] == -9
                            and ready[1]["seq"] < e["seq"] < recovered["seq"] for e in denial)
                    and any(e["slot"] == 8 and e["number"] == 6 and e["result"] == -9
                            and admit[1]["seq"] < e["seq"] < ready[1]["seq"] for e in denial)
                    and all(e["operation"] == 42 for e in by_name["r03_ipc"] if e["receiver"] == 108)
                    and all(e["seq"] < retired["seq"] for e in by_name["r03_ipc"] if e["receiver"] == 108),
                    "secondary generation-2 recovery or stale capability denial absent")
    else:
        require(not storage_checks and not retired_nic_irqs
                and not by_name.get("r04_nic_dma_fault") and not by_name.get("r04_nic_dma_drain"),
                "unexpected terminal NIC fault evidence")
    if not nic_restart:
        require(not by_name.get("r04_nic_quiet") and not by_name.get("r04_nic_restart")
                and not any(e["kind"].startswith("NIC_RECOVERY") for name in ("r03_block","r03_wake")
                            for e in by_name.get(name, [])), "unexpected secondary readmission")
    services = one("r03_services_start")
    require(
        services["case"] == case_numbers[case]
        and services["processes"]
        == 6 + int(boot_profile in ("installer", "install-cut")) + int(active_nic) + int(service)
        and all(
            services[k] is False
            for k in (
                "kernel_handles_files",
                "kernel_drives_block_queue",
                "models_privileged",
            )
        ),
        "incorrect service boundary",
    )
    tasks = {}
    live = set()
    cpu = Counter()
    ticks = 0
    idle = 0
    grants = {}
    revoked = set()
    qi_active = None
    qi_retired = set()
    qi_token = 0
    qi_enabled = require_qi or bool(by_name.get("r03_irte_publish") or by_name.get("r03_irte_retire"))
    reports = []
    application_epochs = []
    roles = {
        0: "driver",
        1: "storage",
        2: "client",
        3: "probe",
        4: "compute",
        6: "hardwareprobe",
    }
    if boot_profile in ("installer", "install-cut"):
        roles[7] = "installer"
    if active_nic:
        roles[8] = "secondarydriver"
    if service:
        roles[9] = "secondaryservice"
    for event in events:
        name = event["event"]
        if name in ("r03_process_admit", "r03_image_activate"):
            app = name == "r03_image_activate"
            slot = 5 if app else event["slot"]
            require(
                (slot == 5 if app else slot in roles) and slot not in live,
                "duplicate live process admission",
            )
            role = "application" + str(event["epoch"]) if app else roles[slot]
            expected = manifest["native_services"].get(role)
            require(
                expected is not None
                and event["signature_verified"] is True
                and event["image_sha256"] == expected["image_sha256"]
                and event["rights"] == expected["rights"]
                and event["uid"] == expected["uid"],
                "unverified executable or expanded warrant",
            )
            require(
                event["root"] % 4096 == 0
                and event["root"] > 0
                and 0x401000 <= event["entry"] < 0xB00000,
                "invalid ELF context",
            )
            require(
                all(event["root"] != tasks[n]["root"] for n in live),
                "live processes share a root",
            )
            tasks[slot] = event
            live.add(slot)
            if app:
                require(
                    event["key_scope"] == "PUBLIC_DEVELOPMENT_TEST_ROOT",
                    "wrong signing scope",
                )
                application_epochs.append(event["epoch"])
        elif name in ("r04_irte_publish", "r04_irte_retire"):
            require(grant_profile and qi_token < event["token"] <= 0xffffffff,
                    "secondary invalidation token out of order")
            qi_token = event["token"]
        elif name in ("r03_irte_publish", "r03_irte_retire"):
            generation = event["generation"]
            require(
                event["bdf"] == 40 and event["vector"] == 65 and event["index"] == 0
                and qi_token < event["token"] <= 0xffffffff
                and event["queue_drained"] is True,
                "invalid hardware interrupt invalidation receipt",
            )
            qi_token = event["token"]
            if name == "r03_irte_publish":
                require(
                    qi_active is None and generation == len(grants) + 1
                    and (generation == 1 or generation - 1 in revoked),
                    "interrupt entry published before prior retirement",
                )
                qi_active = generation
            else:
                require(
                    qi_active == generation and generation in grants
                    and generation not in qi_retired and generation not in revoked,
                    "interrupt entry retired outside current generation",
                )
                qi_active = None
                qi_retired.add(generation)
        elif name == "r03_device_grant":
            generation = event["generation"]
            require(
                generation == len(grants) + 1
                and event["bdf"] == 40
                and event["dma_pages"] == 32
                and event["iova"] == 0x10000000
                and event["irq"] == 65
                and event["iommu"] is True
                and event["interrupt_remapping"] is True,
                "expanded or duplicate device grant",
            )
            require(
                not grants or generation - 1 in revoked,
                "old device authority survived restart",
            )
            require(not qi_enabled or qi_active == generation, "device granted without completed IRTE publication")
            grants[generation] = event["owner"]
        elif name == "r03_device_revoke":
            generation = event["generation"]
            require(
                generation in grants
                and generation not in revoked
                and event["dma_pages_reclaimed"] == 32
                and event["bus_master_disabled"] is True
                and event["translations_invalidated"] is True,
                "incomplete device revocation",
            )
            require(not qi_enabled or generation in qi_retired, "DMA revoked without completed IRTE retirement")
            revoked.add(generation)
        elif name == "r03_tick":
            ticks += 1
            require(
                event["tick"] == ticks and 0 <= event["runnable_mask"] < (1024 if service else (512 if active_nic else 256)),
                "tick sequence mismatch",
            )
            slot = event["slot"]
            if slot == -1:
                require(event["pid"] == 0, "idle billed to process")
                idle += 1
            else:
                require(
                    slot in live and event["pid"] == tasks[slot]["pid"],
                    "CPU accounting charged wrong process",
                )
                cpu[event["pid"]] += 1
        elif name == "r03_user_report":
            slot = event["slot"]
            require(
                slot in live
                and event["pid"] == tasks[slot]["pid"]
                and event["root"] == tasks[slot]["root"]
                and event["cs"] == 27
                and event["tick"] == ticks,
                "user report lacks actual trap identity",
            )
            require(
                event["code"] not in (0xFEE, 0xFFF, 0xF01, 0xF02),
                "user program assertion or IPC failure",
            )
            if event["code"] == 0x350:
                require(
                    slot == 5 and event["a"] == tasks[slot]["epoch"],
                    "application epoch behavior mismatch",
                )
            reports.append(event)
        elif name == "r03_user_fault":
            slot = event["slot"]
            require(
                slot in live
                and event["pid"] == tasks[slot]["pid"]
                and event["root"] == tasks[slot]["root"]
                and event["cs"] == 27
                and 0x401000 <= event["rip"] < 0xB00000,
                "fault lacks CPU context",
            )
            require(
                (
                    slot == 3
                    and (event["vector"], event["error"], event["address"])
                    == (14, 4, 0xC00000)
                )
                or (slot == 6 and event["vector"] == 13 and event["error"] == 0)
                or (slot == 0 and case == "driver-fault" and event["vector"] == 6)
                or (nic_retire and not nic_dma_retire and slot == 8 and event["vector"] == 6 and event["error"] == 0),
                "unexpected user fault",
            )
        elif name == "r03_irq":
            require(not qi_enabled or qi_active == event["generation"], "IRQ delivered without active IRTE")
            require(
                event["vector"] == 65
                and event["generation"] in grants
                and event["generation"] not in revoked
                and event["owner"] == grants[event["generation"]],
                "interrupt delegated outside current device domain",
            )
        elif name == "r03_process_finish":
            slot = event["slot"]
            require(
                slot in live
                and event["pid"] == tasks[slot]["pid"]
                and event["cpu_ticks"] == cpu[event["pid"]]
                and event["owner_pages"] == 0
                and event["pages_reclaimed"] > 0
                and event["state"] in ("TERMINATED", "FAULTED"),
                "unreclaimed or unaccounted process",
            )
            if slot == 0:
                require(
                    len(revoked) == len(grants),
                    "driver memory freed before DMA revocation",
                )
            live.remove(slot)
    if boot_profile == "install-cut":
        cut = one("kernel_install_cut")
        require(
            returncode == 33
            and events[-1] is cut
            and cut["committed_parts"] == 2
            and cut["manifest_published"] is False
            and cut["authority_restored"] is False
            and "r03_complete" not in by_name
            and [e["a"] for e in reports if e["slot"] == 7 and e["code"] == 0x362]
            == [1, 2]
            and not any(e["slot"] == 7 and e["code"] == 0x363 for e in reports),
            "not an interrupted kernel-image staging operation",
        )
        return events
    if case == "interrupt":
        end = events[-1]
        require(
            returncode == 33
            and end["event"] == "r03_power_cut"
            and end["generation"] == 3
            and end["commit_written"] is False
            and end["authority_restored"] is False
            and "r03_complete" not in by_name,
            "not an interrupted transaction",
        )
        return events
    if case == "corrupt":
        require(
            returncode == 35
            and events[-1].get("code") == "R03_FILESYSTEM_CORRUPTION_REJECTED"
            and any(e["code"] == 0x32F and e["slot"] == 1 for e in reports)
            and "r03_complete" not in by_name,
            "corrupt volume accepted",
        )
        return events
    require(
        returncode == 33
        and events[-1]["event"] == "r03_complete"
        and "panic" not in by_name
        and not live,
        "no complete native teardown",
    )
    require(not qi_enabled or (qi_active is None and qi_retired == revoked), "interrupt entry survived teardown")
    end = one("r03_complete")
    require(
        end["case"] == case_numbers[case]
        and end["baseline_frames"] == end["final_frames"]
        and end["kernel_canary_preserved"] is True
        and end["hardware_qualified"] is False
        and end["release_qualified"] is False,
        "resource leak or unearned promotion",
    )
    require(
        end["device_irqs"] == len(by_name.get("r03_irq", [])) > 0
        and grants.keys() == revoked,
        "unaccounted device interrupt or grant",
    )
    accounting = one("r03_accounting")
    require(
        accounting["cpu_ticks"] == sum(cpu.values())
        and accounting["idle_ticks"] == idle
        and accounting["total_ticks"] == ticks == end["ticks"]
        and sum(cpu.values()) + idle == ticks
        and accounting["max_ready_wait"] <= accounting["starvation_bound"] == (10 if dual_discovery else 8),
        "accounting or starvation bound mismatch",
    )
    require(
        any(
            e["code"] == (0x430 if network_profile else 0x330) and e["slot"] == 2
            for e in reports
        )
        and any(
            e["code"] == 0x311
            and e["slot"] == 4
            and e["a"] == 4
            and e["b"] == 12499997651552
            for e in reports
        ),
        "unrelated process did not complete",
    )
    require(
        any(
            e["code"] == (0x425 if network_profile else 0x325)
            and e["a"] == 102
            and e["b"] >= 1
            for e in reports
        ),
        "no real file handle reclamation",
    )
    if boot_profile is not None:
        require(
            any(
                e["slot"] == 3 and e["number"] == 12 and e["result"] == -13
                for e in by_name.get("r03_syscall_denied", [])
            ),
            "ordinary process obtained kernel-install source authority",
        )
        if boot_profile == "installer":
            require(
                any(e["slot"] == 3 and e["code"] == 0x314 for e in reports)
                and len([e for e in reports if e["slot"] == 7 and e["code"] == 0x363])
                == 1
                and any(
                    e["slot"] == 7 and e["number"] == 12 and e["result"] == -14
                    for e in by_name.get("r03_syscall_denied", [])
                ),
                "installer completion, private directory denial or pointer denial absent",
            )
    require(
        any(
            e["slot"] == 3 and e["number"] == 10 and e["result"] == -13
            for e in by_name.get("r03_syscall_denied", [])
        ),
        "unauthorized update not rejected",
    )
    require(
        any(e["slot"] == 3 for e in by_name.get("r03_user_fault", [])),
        "no CPU hardware-access denial",
    )
    require(
        any(
            e["slot"] == 6 and e["vector"] == 13
            for e in by_name.get("r03_user_fault", [])
        ),
        "no CPU PCI-configuration denial",
    )
    fault_case = case in ("driver-fault", "dma-fault")
    require(
        end["driver_restarts"] == end["driver_faults"] == int(fault_case),
        "wrong fault containment result",
    )
    if fault_case:
        restart = one("r03_driver_restart")
        require(
            restart["generation"] == 2
            and restart["fresh_pid"] == 1100
            and restart["preauthorized_budget"] == 1
            and restart["old_grants_restored"] is False,
            "recovered data restored device authority",
        )
    quiet_events = by_name.get("r03_irq_quiet", [])
    retired_irqs = by_name.get("r03_retired_irq", [])
    require(not retired_irqs or quiet_events, "retired interrupts lack quiet checkpoint")
    if quiet_events:
        quiet = one("r03_irq_quiet")
        require(fault_case, "unexpected IRQ retirement")
        revocation = next(e for e in by_name["r03_device_revoke"] if e["generation"] == 1)
        grant = next(e for e in by_name["r03_device_grant"] if e["generation"] == 2)
        require(
            quiet["vector"] == 65 and quiet["generation"] == 1
            and 1 <= quiet["quiet_ticks"] <= quiet["tick"] - quiet["start_tick"] <= 16
            and quiet["drained"] == len(retired_irqs) <= 64
            and quiet["pending"] is False and quiet["in_service"] is False
            and revocation["seq"] < quiet["seq"] < grant["seq"]
            and all(
                e["vector"] == 65 and e["generation"] == 1
                and revocation["seq"] < e["seq"] < quiet["seq"]
                and quiet["start_tick"] <= e["tick"] <= quiet["tick"] - quiet["quiet_ticks"]
                for e in retired_irqs
            ),
            "IRQ retirement not bound to revoked generation",
        )
    msix_events = by_name.get("r03_msix_quiet", [])
    if msix_events:
        msix = one("r03_msix_quiet")
        quiet = one("r03_irq_quiet")
        revocation = next(e for e in by_name["r03_device_revoke"] if e["generation"] == 1)
        require(
            fault_case and msix["bdf"] == 40 and msix["generation"] == 1
            and msix["tick"] == quiet["tick"]
            and msix["pba_clear"] is True and msix["function_masked"] is True
            and revocation["seq"] < msix["seq"] < quiet["seq"],
            "MSI-X PBA clearance not bound to retired device",
        )
    # Older immutable receipts predate the explicit retirement-drain event.
    # If present, the new event must lie strictly between old grant revocation
    # and replacement admission; no non-DMA case may emit it.
    drains = by_name.get("r03_dma_fault_drain", [])
    require(not drains or case == "dma-fault", "unexpected DMA retirement drain")
    if case == "dma-fault":
        fault = one("r03_dma_fault")
        require(
            fault["sid"] == 40
            and fault["reason"] != 0
            and fault["canary_preserved"] is True
            and not 0x10000000 <= fault["iova"] < 0x10020000,
            "no out-of-domain DMA denial",
        )
        if drains:
            drain = one("r03_dma_fault_drain")
            revocation = next(e for e in by_name["r03_device_revoke"] if e["generation"] == 1)
            grant = next(e for e in by_name["r03_device_grant"] if e["generation"] == 2)
            require(
                drain["sid"] == fault["sid"] == 40
                and drain["generation"] == 1
                and 1 <= drain["records"] <= 256
                and drain["canary_preserved"] is True
                and fault["seq"] < revocation["seq"] < drain["seq"] < grant["seq"],
                "DMA retirement drain not bound to revoked generation",
            )
    if case in (
        "recover",
        "recovery",
        "rollback",
        "rollback-replay",
        "rollback-wrong-nonce",
        "disk-rollback",
    ):
        require(
            any(e["code"] == 0x320 and e["b"] == 1 for e in reports),
            "recovery was writable",
        )
    if case in (
        "update",
        "rollback",
        "rollback-replay",
        "rollback-wrong-nonce",
        "disk-rollback",
    ):
        tpm = one("r03_tpm_state")
        require(
            tpm["disk_independent"] is True
            and tpm["nv_orderly"] is False
            and tpm["physical_tpm_qualified"] is False,
            "unqualified rollback boundary",
        )
        if case == "update":
            require(
                (tpm["floor"], tpm["rollback_usage"]) == (1, 1)
                and application_epochs == [1, 2]
                and one("r03_security_floor")["floor"] == 2,
                "signed update did not advance persistent floor",
            )
            require(
                {"Signature", "Image", "ROLLBACK_FLOOR"}
                <= {e["reason"] for e in by_name.get("r03_image_reject", [])},
                "missing signature/image/downgrade rejection",
            )
        elif case == "disk-rollback":
            require(
                (tpm["floor"], tpm["rollback_usage"]) == (2, 1)
                and not application_epochs
                and any(
                    e["reason"] == "ROLLBACK_FLOOR"
                    and e["epoch"] == 1
                    and e["floor"] == 2
                    for e in by_name.get("r03_image_reject", [])
                ),
                "old disk bypassed retained TPM floor",
            )
        elif case == "rollback":
            require(
                (tpm["floor"], tpm["rollback_usage"]) == (2, 1)
                and application_epochs == [1]
                and one("r03_rollback_consumed")["usage"] == 2
                and one("r03_rollback_consumed")["floor_unchanged"] == 2,
                "rollback not authorized once",
            )
        else:
            require(
                (tpm["floor"], tpm["rollback_usage"])
                == (2, 1 if case == "rollback-wrong-nonce" else 2)
                and not application_epochs
                and "r03_rollback_consumed" not in by_name,
                "replayed rollback ticket activated",
            )
        if case not in ("update", "disk-rollback"):
            require(
                any(
                    e["reason"] == "Replay" and e["activated"] is False
                    for e in by_name.get("r03_rollback_reject", [])
                ),
                "rollback replay not rejected",
            )
    return events
