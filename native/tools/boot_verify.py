"""Closed boot-chain/CPU execution contract, supplementing all earlier contracts."""

from contracts import strict_json
from r03_verify import FIELDS as NATIVE_FIELDS, require, verify as verify_native

# loader case, kernel case, executable, CPU profile, initial floor, initial usage
CASES = {
    "provision": ("provision", "format", "kernel1", "normal", 1, 1),
    "restart-v1": ("normal", "restart", "kernel1", "normal", 1, 1),
    "stage-complete": ("stage", "restart", "kernel1", "installer", 1, 1),
    "activate-v2": ("normal", "restart", "kernel2", "normal", 1, 1),
    "restart-v2": ("normal", "restart", "kernel2", "normal", 2, 1),
    "old-disk": ("normal", "restart", None, "reject", 2, 1),
    "bad-slot-signature": ("normal", "restart", None, "reject", 2, 1),
    "bad-slot-image": ("normal", "restart", None, "reject", 2, 1),
    "bad-bootstrap-signature": ("normal", "restart", None, "reject", None, None),
    "recovery": ("recovery", "recovery", "recovery", "recovery", 2, 1),
    "rollback-wrong-nonce": ("rollback-wrong-nonce", "recovery", None, "reject", 2, 1),
    "rollback-bad-signature": (
        "rollback-bad-signature",
        "recovery",
        None,
        "reject",
        2,
        1,
    ),
    "rollback-app-domain": ("rollback-app-domain", "recovery", None, "reject", 2, 1),
    "rollback-authorized": ("rollback", "recovery", "kernel1", "rollback", 2, 1),
    "rollback-replay": ("rollback-replay", "recovery", None, "reject", 2, 2),
    "stage-interrupted": ("stage-cut", "restart", "kernel1", "install-cut", 1, 1),
    "after-stage-interruption": ("normal", "restart", "kernel1", "normal", 1, 1),
    "restage-after-interruption": ("stage", "restart", "kernel1", "installer", 1, 1),
    "activate-restaged": ("normal", "restart", "kernel2", "normal", 1, 1),
    "activate-interrupted": ("activate-cut", "restart", "kernel2", "epoch-cut", 1, 1),
    "after-activation-interruption": ("normal", "restart", "kernel2", "normal", 2, 1),
    "bad-pe": ("normal", "restart", "kernel1", "normal", 1, 1),
}
FIELDS = {
    "loader_entry": "commit:s source_sha256:s nonce:s recovery:b",
    "firmware_block": "block_size:i last_block:i partition:b target_bdf:b",
    "storage_unavailable": "status:i",
    "store_bank_reject": "bank:i",
    "store_root": "generation:i bank:i",
    "slot_manifest_reject": "slot:i",
    "candidate_floor_reject": "epoch:i floor:i",
    "candidate_epoch_gap": "epoch:i floor:i",
    "candidate_image_reject": "epoch:i",
    "kernel_authenticated": "epoch:i floor:i bytes:i image_sha256:s manifest_sha256:s key_scope:s",
    "firmware_image_prepared": "epoch:i context_bytes:i kernel_started:b",
    "firmware_start_image": "epoch:i floor:i readonly:b context_bytes:i",
    "epoch_advance_cut": "floor:i kernel_started:b",
    "rollback_reject": "reason:s floor:i usage:i kernel_started:b",
    "rejected": "code:s",
    **{
        k: NATIVE_FIELDS[k]
        for k in (
            "r03_tpm_command",
            "r03_tpm_state",
            "r03_security_floor",
            "r03_rollback_consumed",
        )
    },
}


def parse(raw: str) -> list[dict]:
    require(len(raw) <= 16 * 1024 * 1024, "unbounded boot transcript")
    result = []
    for line in raw.splitlines():
        if not line.startswith("PHI_BOOT "):
            continue
        event = strict_json(line[9:])
        require(
            type(event) is dict
            and type(event.get("event")) is str
            and event["event"] in FIELDS,
            "unknown loader event",
        )
        fields = dict(part.split(":") for part in FIELDS[event["event"]].split())
        fields.update(schema="i", seq="i", event="s")
        require(set(event) == set(fields), "unexpected loader fields")
        require(
            all(
                type(event[k]) is {"i": int, "b": bool, "s": str}[v]
                for k, v in fields.items()
            ),
            "unexpected loader field type",
        )
        require(
            event["schema"] == 1 and event["seq"] == len(result) and len(result) < 256,
            "invalid loader sequence or event bound",
        )
        result.append(event)
    return result


def verify(
    raw: str, bundle: dict, nonce: str, case: str, returncode: int, timed_out: bool,
    *, require_qi: bool = False,
) -> dict:
    require(case in CASES and not timed_out, "unknown or timed-out boot execution")
    loader_case, kernel_case, name, profile, floor, usage = CASES[case]
    events = parse(raw)
    require(
        bool(events) and events[0]["event"] == "loader_entry", "missing loader entry"
    )
    first = events[0]
    require(
        all(first[k] == bundle[k] for k in ("commit", "source_sha256"))
        and first["nonce"] == nonce
        and first["recovery"] is (loader_case == "recovery"),
        "loader source or challenge mismatch",
    )
    by = {}
    for e in events:
        by.setdefault(e["event"], []).append(e)

    def one(event):
        require(len(by.get(event, [])) == 1, "missing or duplicate loader " + event)
        return by[event][0]

    if floor is not None:
        tpm = one("r03_tpm_state")
        require(
            (tpm["floor"], tpm["rollback_usage"]) == (floor, usage)
            and tpm["nv_orderly"] is False
            and tpm["disk_independent"] is True
            and tpm["physical_tpm_qualified"] is False,
            "wrong kernel NV state",
        )
    if profile == "reject":
        expected = (
            "BOOT_ROLLBACK_REJECTED"
            if loader_case.startswith("rollback")
            else (
                "BOOT_BOOTSTRAP_SIGNATURE"
                if case == "bad-bootstrap-signature"
                else "BOOT_NO_AUTHORIZED_KERNEL"
            )
        )
        require(
            returncode == 35
            and events[-1]["event"] == "rejected"
            and events[-1]["code"] == expected,
            "unauthorized boot was not rejected",
        )
        require(
            not any(line.startswith("PHI ") for line in raw.splitlines())
            and not {
                "firmware_start_image",
                "firmware_image_prepared",
                "kernel_authenticated",
                "r03_security_floor",
                "r03_rollback_consumed",
            }.intersection(by),
            "rejected request executed or consumed authority",
        )
        if loader_case.startswith("rollback"):
            denial = one("rollback_reject")
            reason = (
                "Signature"
                if case == "rollback-bad-signature"
                else "Shape"
                if case == "rollback-app-domain"
                else "Replay"
            )
            require(
                denial["reason"] == reason
                and denial["floor"] == floor
                and denial["usage"] == usage
                and denial["kernel_started"] is False,
                "rollback rejection reason differs",
            )
        if case in ("old-disk", "bad-slot-signature", "bad-slot-image"):
            require(
                any(
                    e["epoch"] == 1 and e["floor"] == 2
                    for e in by.get("candidate_floor_reject", [])
                ),
                "stale kernel did not encounter retained NV floor",
            )
        if case == "bad-slot-signature":
            require(
                any(e["slot"] == 1 for e in by.get("slot_manifest_reject", [])),
                "signature corruption not observed",
            )
        if case == "bad-slot-image":
            require(
                any(e["epoch"] == 2 for e in by.get("candidate_image_reject", [])),
                "kernel image corruption not observed",
            )
        return {"boot_events": events, "native_events": [], "kernel_started": False}
    require("rejected" not in by, "loader rejected a positive execution")
    manifest = bundle["kernels"][name]
    epoch = 1 if name == "kernel1" else 2
    final_floor = max(floor, epoch) if profile != "recovery" else floor
    authenticated = one("kernel_authenticated")
    require(
        authenticated["epoch"] == epoch
        and authenticated["floor"] == final_floor
        and authenticated["image_sha256"] == manifest["efi_sha256"]
        and authenticated["manifest_sha256"] == bundle["signatures"][name]
        and authenticated["bytes"] <= bundle["kernel_image_limit"]
        and authenticated["bytes"] > 0
        and authenticated["key_scope"] == "PUBLIC_DEVELOPMENT_TEST_ROOT",
        "authenticated kernel identity or authority mismatch",
    )
    prepared = one("firmware_image_prepared")
    require(
        prepared["epoch"] == epoch
        and prepared["context_bytes"] == 128
        and prepared["kernel_started"] is False,
        "image not accepted by firmware before execution",
    )
    advanced = by.get("r03_security_floor", [])
    require(
        len(advanced) == int(final_floor > floor), "unexpected kernel epoch advancement"
    )
    if advanced:
        require(
            advanced[0]["floor"] == final_floor
            and advanced[0]["counter_readback"] is True
            and prepared["seq"] < advanced[0]["seq"] < authenticated["seq"],
            "kernel floor advanced before validated firmware preparation",
        )
    consumed = by.get("r03_rollback_consumed", [])
    require(
        len(consumed) == int(profile == "rollback"),
        "unexpected rollback authority consumption",
    )
    if consumed:
        require(
            consumed[0]["usage"] == usage + 1
            and consumed[0]["floor_unchanged"] == floor
            and consumed[0]["readonly"] is True
            and prepared["seq"] < consumed[0]["seq"],
            "rollback changed security floor or did not consume a fresh authorization",
        )
    if profile == "epoch-cut":
        cut = one("epoch_advance_cut")
        require(
            returncode == 33
            and events[-1] is cut
            and cut["floor"] == 2
            and cut["kernel_started"] is False
            and "firmware_start_image" not in by
            and not any(line.startswith("PHI ") for line in raw.splitlines()),
            "not an interruption between committed epoch and execution",
        )
        return {"boot_events": events, "native_events": [], "kernel_started": False}
    started = one("firmware_start_image")
    readonly = profile in ("rollback", "recovery")
    require(
        events[-1] is started
        and started["epoch"] == epoch
        and started["floor"] == final_floor
        and started["readonly"] is readonly
        and started["context_bytes"] == 128
        and authenticated["seq"] < started["seq"],
        "invalid image execution handoff",
    )
    native = verify_native(
        raw, manifest, nonce, kernel_case, returncode, False, boot_profile=profile, require_qi=require_qi
    )
    contexts = [e for e in native if e["event"] == "boot_context"]
    require(len(contexts) == 1, "missing copied boot context")
    context = contexts[0]
    require(
        context["epoch"] == epoch
        and context["floor"] == final_floor
        and context["readonly"] is readonly
        and context["copied_before_handoff"] is True
        and context["purpose"] == (3 if profile == "rollback" else 2 if readonly else 1)
        and context["seq"]
        < next(e["seq"] for e in native if e["event"] == "exit_boot_services"),
        "boot handoff context escaped or was retained through firmware exit",
    )
    require(
        not readonly
        or not any(
            e["event"] == "r03_process_admit" and e["slot"] == 7 for e in native
        ),
        "read-only recovery admitted installer",
    )
    reports = [e for e in native if e["event"] == "r03_user_report"]
    denials = [e for e in native if e["event"] == "r03_syscall_denied"]
    require(
        any(
            e["slot"] == 2 and e["code"] == 0x335 and e["a"] == 512 and e["b"] == 1024
            for e in reports
        )
        and any(
            e["slot"] == 2 and e["number"] == 12 and e["result"] == -13 for e in denials
        ),
        "application update warrant was not denied kernel-install authority",
    )
    if readonly:
        require(
            any(e["slot"] == 2 and e["code"] == 0x334 for e in reports)
            and any(
                e["slot"] == 2 and e["number"] == 10 and e["result"] == -13
                for e in denials
            ),
            "read-only environment restored application update or installer authority",
        )
    if case == "bad-pe":
        require(
            any(e["epoch"] == 2 for e in by.get("candidate_image_reject", [])),
            "signed malformed PE was not rejected before epoch advancement",
        )
    return {"boot_events": events, "native_events": native, "kernel_started": True}
