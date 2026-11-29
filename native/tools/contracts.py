"""Closed, bounded public metadata contracts. No imports from constitutional internals."""
import hashlib
import json
import re

HASH = re.compile(r"[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
CRITERIA = ("relevance", "reproduction", "uniqueness", "minimality", "verification",
            "regression_testing", "provenance", "accountability", "maintainer_time")
REGISTRY_STATUSES = ("ARCHIVED", "ANALYZED", "BUILD_VERIFIED", "EMULATION_VERIFIED",
                     "HARDWARE_VERIFIED", "MAINTAINED", "UNSUPPORTED", "QUARANTINED")
OBSERVATIONS = {
    "native_boot": True, "firmware_handoff": True, "supervisor_page_faults": True,
    "timer_interrupts": True, "user_processes": False, "persistent_storage": False,
    "native_network": False, "native_graphics": False,
    "hardware_qualified": False, "release_qualified": False,
}
OBSERVATIONS_R02 = {
    **OBSERVATIONS, "user_processes": True, "owned_descriptors": True,
    "guarded_kernel_stacks": True, "bounded_kernel_heap": True,
    "preemptive_scheduler": True, "resource_reclamation": True,
    "capability_ipc": True, "authorized_shared_memory": True,
    "capability_discovery": True, "native_driver_isolation": False,
    "signed_updates": False,
}
R02_PROFILE = "X86_64_QEMU_R02_PROCESS_REFERENCE"
R02_LIMITS = {"vcpus": 1, "processes": 8, "kernel_heap_slabs": 128,
              "kernel_slab_bytes": 256, "user_heap_pages": 4,
              "message_bytes": 64, "queue_messages": 4, "starvation_ticks": 8,
              "clock_unit": "APIC_TICK"}


def strict_json(raw, limit=1_000_000):
    if not isinstance(raw, (str, bytes)) or len(raw) > limit:
        raise ValueError("JSON input bound")
    def unique(pairs):
        value = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate JSON field")
            value[key] = item
        return value
    def invalid_constant(_value):
        raise ValueError("nonfinite JSON number")
    try:
        return json.loads(raw, object_pairs_hook=unique, parse_constant=invalid_constant)
    except (RecursionError, UnicodeError) as exc:
        raise ValueError("invalid JSON structure") from exc


def exact(value, fields):
    if type(value) is not dict or set(value) != set(fields):
        raise ValueError("unexpected contract fields")


def text(value, maximum=2048):
    if type(value) is not str or not value.strip() or len(value) > maximum or any(ord(c) < 32 for c in value):
        raise ValueError("invalid bounded text")


def validate_observation(value):
    if type(value) is not dict:
        raise ValueError("observation must be an object")
    r02 = value.get("schema") == "phikernel.native.observation.v2"
    fields = {"schema", "repository", "commit", "source_sha256", "image_sha256", "serial_sha256",
              "firmware_code_sha256", "execution_kind", "reported_status", "authority", "grants", "observations"}
    exact(value, fields | ({"reference_profile", "limits"} if r02 else set()))
    if type(value["schema"]) is not str or value["schema"] not in {"phikernel.native.observation.v1", "phikernel.native.observation.v2"} or value["repository"] != "MichaelWave369/PhiKernel":
        raise ValueError("unsupported source contract")
    if type(value["commit"]) is not str or not COMMIT.fullmatch(value["commit"]):
        raise ValueError("invalid commit")
    for field in ("source_sha256", "image_sha256", "serial_sha256", "firmware_code_sha256"):
        if type(value[field]) is not str or not HASH.fullmatch(value[field]):
            raise ValueError("invalid hash")
    if value["execution_kind"] != "QEMU_TCG_EXECUTION" or value["reported_status"] != "EMULATION_VERIFIED":
        raise ValueError("unsupported execution claim")
    if value["authority"] != "NONE" or value["grants"] != []:
        raise ValueError("observations cannot grant authority")
    expected_observations = OBSERVATIONS_R02 if r02 else OBSERVATIONS
    if r02:
        if value["reference_profile"] != R02_PROFILE:
            raise ValueError("unsupported native reference profile")
        exact(value["limits"],R02_LIMITS)
        if any(type(value["limits"][k]) is not type(v) or value["limits"][k] != v for k,v in R02_LIMITS.items()):
            raise ValueError("unsupported native reference bounds")
    exact(value["observations"], expected_observations)
    if any(type(value["observations"][k]) is not bool or value["observations"][k] is not expected
           for k, expected in expected_observations.items()):
        raise ValueError("unsupported capability promotion")
    return value


def validate_registry(value):
    exact(value, {"schema", "name", "statuses", "entries"})
    if value["schema"] != "phikernel.legacy-hardware.v1" or value["name"] != "PhiOS Legacy Hardware Preservation Registry" or value["statuses"] != list(REGISTRY_STATUSES):
        raise ValueError("unsupported preservation registry")
    if type(value["entries"]) is not list or len(value["entries"]) > 4096:
        raise ValueError("registry bound")
    identifiers = set()
    for entry in value["entries"]:
        exact(entry, {"id", "status", "provenance", "upstream_references", "licenses", "hardware_ids",
                      "specifications", "historical_compatibility", "known_vulnerabilities", "build_requirements",
                      "test_evidence", "maintenance_status", "restoration_requirements", "native_compatibility"})
        text(entry["id"], 128)
        if entry["id"] in identifiers or entry["status"] not in REGISTRY_STATUSES:
            raise ValueError("duplicate identity or invalid registry status")
        identifiers.add(entry["id"])
        # v1 admits documentation-only preservation records. Higher statuses require a future evidence verifier.
        if entry["status"] not in {"ARCHIVED", "ANALYZED", "UNSUPPORTED", "QUARANTINED"} or entry["native_compatibility"] != "UNSUPPORTED":
            raise ValueError("native driver qualification requires independent device evidence")
        for field in ("provenance", "historical_compatibility", "maintenance_status"):
            text(entry[field])
        for field in ("upstream_references", "licenses", "hardware_ids", "specifications", "known_vulnerabilities",
                      "build_requirements", "test_evidence", "restoration_requirements"):
            if type(entry[field]) is not list or len(entry[field]) > 64:
                raise ValueError("registry field bound")
            for item in entry[field]:
                text(item)
        if not entry["upstream_references"] or not entry["licenses"] or not entry["restoration_requirements"]:
            raise ValueError("missing provenance, license or restoration boundary")
    return value


def admit_candidate(request, suite, prior_fingerprints):
    exact(request, {"schema", "issue", "problem_key", "criteria", "authority"})
    if request["schema"] != "phikernel.native.contribution.v1" or request["authority"] != "NONE":
        raise ValueError("invalid contribution request")
    if type(request["issue"]) is not int or request["issue"] <= 0:
        raise ValueError("existing work item required")
    text(request["problem_key"], 128)
    exact(request["criteria"], CRITERIA)
    for field in CRITERIA:
        text(request["criteria"][field])
    if suite.get("schema") != "phikernel.native.suite.v1" or suite.get("status") != "PASS" or suite.get("dirty") is not False:
        raise ValueError("clean successful execution suite required")
    if suite.get("hardware_qualified") is not False or suite.get("release_qualified") is not False or suite.get("authority") != "NONE":
        raise ValueError("contribution cannot expand qualification or authority")
    if type(suite.get("commit")) is not str or not COMMIT.fullmatch(suite["commit"]) or type(suite.get("source_sha256")) is not str or not HASH.fullmatch(suite["source_sha256"]):
        raise ValueError("exact commit and source hashes required")
    expected_runs = {"normal", "stale-key", "panic", "unexpected-fault", "cold-restart"}
    if type(suite.get("vm_runs")) is not dict or set(suite["vm_runs"]) != expected_runs or any(r.get("status") != "PASS" for r in suite["vm_runs"].values()):
        raise ValueError("missing actual VM acceptance cases")
    identity = {"repository": "MichaelWave369/PhiKernel", "issue": request["issue"], "problem_key": request["problem_key"]}
    fingerprint = hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if fingerprint in prior_fingerprints:
        raise ValueError("duplicate finding/work item")
    return {"schema": "phikernel.native.admission.v1", "status": "CANDIDATE_FOR_HUMAN_REVIEW",
            "commit": suite["commit"], "source_sha256": suite["source_sha256"], "fingerprint": fingerprint,
            "authority": "NONE", "human_review_required": True, "automatic_merge": False,
            "note": "Technical evidence gate passed; relevance, uniqueness, minimality and accountability still require review."}
