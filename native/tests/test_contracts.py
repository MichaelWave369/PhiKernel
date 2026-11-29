"""Host-only negative contract checks. Fixture records do not prove VM execution."""
import copy
import json
from pathlib import Path
import sys
import unittest

NATIVE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(NATIVE / "tools"))
from contracts import OBSERVATIONS, OBSERVATIONS_R02, R02_LIMITS, R02_PROFILE, admit_candidate, strict_json, validate_observation, validate_registry


def observation_fixture():
    return {"schema": "phikernel.native.observation.v1", "repository": "MichaelWave369/PhiKernel",
            "commit": "a" * 40, "source_sha256": "b" * 64, "image_sha256": "c" * 64,
            "serial_sha256": "d" * 64, "firmware_code_sha256": "e" * 64,
            "execution_kind": "QEMU_TCG_EXECUTION", "reported_status": "EMULATION_VERIFIED",
            "authority": "NONE", "grants": [], "observations": dict(OBSERVATIONS)}


class ContractTests(unittest.TestCase):
    def test_r02_public_contract_is_bounded_and_does_not_reinterpret_v1(self):
        value = observation_fixture()
        value.update(schema="phikernel.native.observation.v2",observations=dict(OBSERVATIONS_R02),
                     reference_profile=R02_PROFILE,limits=dict(R02_LIMITS))
        self.assertEqual(validate_observation(value),value)
        schema = strict_json((NATIVE / "contracts/observation-v2.schema.json").read_text())
        self.assertEqual(set(schema["required"]),set(value))
        self.assertEqual(set(schema["properties"]["observations"]["required"]),set(OBSERVATIONS_R02))
        self.assertEqual(set(schema["properties"]["limits"]["required"]),set(R02_LIMITS))
        for key in OBSERVATIONS_R02:
            changed = copy.deepcopy(value)
            changed["observations"][key] = not changed["observations"][key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_observation(changed)
        changed = copy.deepcopy(value)
        changed["limits"]["vcpus"] = True
        with self.assertRaises(ValueError):
            validate_observation(changed)
        changed = copy.deepcopy(value)
        changed["schema"] = "phikernel.native.observation.v1"
        with self.assertRaises(ValueError):
            validate_observation(changed)
    def test_rejects_ambiguous_and_unbounded_json(self):
        for raw in ('{"x":1,"x":2}', '{"x":NaN}', '{"x":Infinity}', 'x' * 1_000_001):
            with self.subTest(raw=raw[:40]), self.assertRaises(ValueError):
                strict_json(raw)

    def test_public_observation_and_schema_agree(self):
        value = observation_fixture()
        self.assertEqual(validate_observation(value), value)
        schema = strict_json((NATIVE / "contracts/observation-v1.schema.json").read_text())
        self.assertEqual(set(schema["required"]), set(value))
        self.assertEqual(set(schema["properties"]["observations"]["required"]), set(OBSERVATIONS))
        self.assertFalse(schema["additionalProperties"])

    def test_rejects_authority_and_capability_expansion(self):
        for key, value in (("authority", "CONTROL"), ("grants", ["boot"]), ("commit", "wrong"),
                           ("source_sha256", "a" * 63), ("reported_status", "HARDWARE_VERIFIED"),
                           ("execution_kind", "SIMULATED"), ("private_state", {})):
            changed = observation_fixture()
            changed[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_observation(changed)
        for key in OBSERVATIONS:
            changed = observation_fixture()
            changed["observations"][key] = not changed["observations"][key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_observation(changed)
        changed = observation_fixture()
        changed["observations"]["native_boot"] = 1
        with self.assertRaises(ValueError):
            validate_observation(changed)

    def test_preservation_cannot_become_driver_compatibility(self):
        registry = strict_json((NATIVE / "registry/legacy-hardware.json").read_text())
        validate_registry(registry)
        for status in ("BUILD_VERIFIED", "EMULATION_VERIFIED", "HARDWARE_VERIFIED", "MAINTAINED"):
            changed = copy.deepcopy(registry)
            changed["entries"][0]["status"] = status
            with self.subTest(status=status), self.assertRaises(ValueError):
                validate_registry(changed)
        changed = copy.deepcopy(registry)
        changed["entries"][0]["native_compatibility"] = "SUPPORTED"
        with self.assertRaises(ValueError):
            validate_registry(changed)
        changed = copy.deepcopy(registry)
        changed["entries"].append(copy.deepcopy(changed["entries"][0]))
        with self.assertRaises(ValueError):
            validate_registry(changed)

    def test_contribution_gate_rejects_missing_checks_and_duplicates(self):
        request = strict_json((NATIVE / "contribution.json").read_text())
        suite = {"schema": "phikernel.native.suite.v1", "status": "PASS", "dirty": False,
                 "hardware_qualified": False, "release_qualified": False, "authority": "NONE",
                 "commit": "a" * 40, "source_sha256": "b" * 64,
                 "vm_runs": {name: {"status": "PASS"} for name in ("normal", "panic", "stale-key", "unexpected-fault", "cold-restart")}}
        receipt = admit_candidate(request, suite, [])
        self.assertTrue(receipt["human_review_required"])
        self.assertFalse(receipt["automatic_merge"])
        self.assertEqual(receipt["authority"], "NONE")
        with self.assertRaises(ValueError):
            admit_candidate(request, suite, [receipt["fingerprint"]])
        for field in request["criteria"]:
            changed = copy.deepcopy(request)
            del changed["criteria"][field]
            with self.subTest(field=field), self.assertRaises(ValueError):
                admit_candidate(changed, suite, [])
        for key, value in (("dirty", True), ("status", "FAIL"), ("commit", ""),
                           ("hardware_qualified", True), ("authority", "CONTROL"), ("vm_runs", {})):
            changed = copy.deepcopy(suite)
            changed[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                admit_candidate(request, changed, [])
