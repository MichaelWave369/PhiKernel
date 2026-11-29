"""Parser security tests from a strictly labeled host fixture, never boot proof."""
import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from run import verify_transcript


def fixture():
    manifest = {"source_sha256": "a" * 64, "commit": "b" * 40, "mode": "panic"}
    nonce = "c" * 32
    events = [
        {"event": "boot", **manifest, "nonce": nonce},
        {"event": "memory_map", "descriptors": 10, "descriptor_size": 48, "descriptor_version": 1, "conventional_pages": 64, "attempt": 0},
        {"event": "exit_boot_services", "attempt": 0, "status": 0},
        {"event": "kernel_entry", "firmware_services_available": False, "linux_present": False},
        {"event": "cpu", "long_mode": True, "nx": True, "apic": True},
        {"event": "panic", "code": "RUST_PANIC"},
    ]
    for i, event in enumerate(events):
        event.update(schema=1, seq=i)
    return manifest, nonce, events


def wire(events):
    return "\n".join("PHI " + json.dumps(e) for e in events)


class EvidenceTests(unittest.TestCase):
    def test_fixture_parser_path_is_not_a_vm_receipt(self):
        manifest, nonce, events = fixture()
        self.assertEqual(verify_transcript(wire(events), manifest, nonce, 35, False), events)

    def test_fail_closed_on_incomplete_reordered_replayed_and_tampered_data(self):
        manifest, nonce, events = fixture()
        variants = [events[:-1], events[1:], list(reversed(events)), events + [events[-1]]]
        for index, key, value in [(0, "commit", "0" * 40), (0, "nonce", "0" * 32),
                                  (0, "simulated", True), (1, "descriptors", True),
                                  (2, "status", False), (4, "nx", 1), (5, "code", "invented")]:
            changed = copy.deepcopy(events)
            changed[index][key] = value
            variants.append(changed)
        for changed in variants:
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                verify_transcript(wire(changed), manifest, nonce, 35, False)
        for returncode, timeout in ((0, False), (35, True), (-1, False)):
            with self.assertRaises(ValueError):
                verify_transcript(wire(events), manifest, nonce, returncode, timeout)
        for raw in ('PHI {"schema":1,"schema":1}', 'PHI []', 'PHI {"schema":true}', '', 'fixture-only'):
            with self.assertRaises(ValueError):
                verify_transcript(raw, manifest, nonce, 35, False)
