"""Host-only boot contract rejection tests; these are never QEMU evidence."""

import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from boot_build import rollback_ticket
from boot_verify import parse
from boot_volume import make_boot_volume, make_recovery_volume, PATHS


class BootContractTests(unittest.TestCase):
    def test_loader_events_reject_extra_fields_duplicate_keys_types_and_sequence(self):
        first = {
            "schema": 1,
            "seq": 0,
            "event": "loader_entry",
            "commit": "a" * 40,
            "source_sha256": "b" * 64,
            "nonce": "c" * 32,
            "recovery": False,
        }
        self.assertEqual(len(parse("PHI_BOOT " + json.dumps(first))), 1)
        for bad in (
            dict(first, schema=True),
            dict(first, seq=1),
            dict(first, authority="RESTORED"),
            dict(first, event="simulated_success"),
            dict(first, recovery=0),
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                parse("PHI_BOOT " + json.dumps(bad))
        with self.assertRaises(ValueError):
            parse('PHI_BOOT {"schema":1,"schema":1}')

    def test_volume_is_order_independent_and_recovery_excludes_normal_kernel(self):
        files = {path: (path + "\0original").encode() for path in PATHS}
        self.assertEqual(
            make_boot_volume(files),
            make_boot_volume(dict(reversed(list(files.items())))),
        )
        recovery = {k: v for k, v in files.items() if "KERNEL." not in k}
        image = make_recovery_volume(recovery)
        self.assertNotIn(files["EFI/PHI/KERNEL.EFI"], image)
        self.assertIn(files["EFI/PHI/RECOVER.EFI"], image)
        for value in (
            files,
            {k: v for k, v in recovery.items() if not k.endswith(".SIG")},
        ):
            with self.assertRaises(ValueError):
                make_recovery_volume(value)

    def test_kernel_ticket_cannot_authorize_application_rollback(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature

        raw = rollback_ticket("01" * 16, b"original kernel")
        key = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
            )
        )
        key.verify(raw[128:], b"PHI-KERN-RB-V4\0\0" + raw[:128])
        with self.assertRaises(InvalidSignature):
            key.verify(raw[128:], b"PHI-ROLLBACK-V3\0" + raw[:128])
        with self.assertRaises(ValueError):
            rollback_ticket("01" * 16, b"kernel", floor=1)


if __name__ == "__main__":
    unittest.main()
