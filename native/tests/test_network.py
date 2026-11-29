"""Host-only network parser/contract negatives; these fixtures are not VM evidence."""

import json
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from network_peer import (
    checksum,
    udp,
    decode_wire,
    classify_guest,
    parse_guest,
    GUEST_MAC,
    PEER_MAC,
    GUEST,
    PEER,
    LOCAL_PORT,
    PEER_PORT,
)
from r03_verify import verify


class NetworkHostTests(unittest.TestCase):
    def test_independent_wire_checksum_and_guest_parser_reject_modified_payload(self):
        self.assertEqual(
            checksum(bytes([0, 1, 0xF2, 3, 0xF4, 0xF5, 0xF6, 0xF7])), 0x220D
        )
        self.assertEqual(checksum(bytes([1, 2, 3])), 0xFBFD)
        packet = bytearray(udp(b"original odd payload"))
        packet[:6] = PEER_MAC
        packet[6:12] = GUEST_MAC
        packet[26:30] = GUEST
        packet[30:34] = PEER
        struct.pack_into("!HH", packet, 34, LOCAL_PORT, PEER_PORT)
        self.assertEqual(parse_guest(bytes(packet)), ("UDP", b"original odd payload"))
        packet[42] ^= 1
        with self.assertRaises(ValueError):
            parse_guest(bytes(packet))

    def test_dma_fault_artifact_is_exact_bounded_and_never_normal_traffic(self):
        self.assertEqual(
            classify_guest(bytes(60), True), ("DMA_BLOCKED_ZERO_FRAME", b"")
        )
        for packet, enabled in [
            (bytes(60), False),
            (bytes(59), True),
            (bytes(61), True),
            (bytes(59) + b"x", True),
        ]:
            with self.subTest(enabled=enabled), self.assertRaises(ValueError):
                classify_guest(packet, enabled)

    def test_startup_mld_is_exact_first_frame_only_and_never_native_traffic(self):
        # Raw first frame retained in failed CI artifact 15330373315, without
        # the four-byte QEMU socket framing prefix.
        frame = bytes.fromhex(
            "3333ff36900152540036900186dd6000000000200001"
            "00000000000000000000000000000000"
            "ff0200000000000000000001ff369001"
            "3a000502000001008300603400000000"
            "ff0200000000000000000001ff369001"
        )
        self.assertEqual(len(frame), 86)
        self.assertEqual(
            classify_guest(frame, first_frame=True), ("STARTUP_MLD_ARTIFACT", b"")
        )
        for invalid, first in [
            (frame, False),
            (frame[:-1], True),
            (frame + b"\0", True),
            (frame[:-1] + b"\x02", True),
            (frame[:6] + bytes(6) + frame[12:], True),
        ]:
            with self.subTest(first=first), self.assertRaises(ValueError):
                classify_guest(invalid, first_frame=first)
        with self.assertRaises(ValueError):
            parse_guest(frame)

    def test_raw_capture_decoder_rejects_truncation_excess_and_oversized_frames(self):
        frame = bytes(60)
        raw = struct.pack("!I", 60) + frame
        self.assertEqual(decode_wire(raw), [frame])
        for bad in [raw[:-1], b"x", struct.pack("!I", 2049) + bytes(2049), raw * 65]:
            with self.assertRaises(ValueError):
                decode_wire(bad)

    def test_network_cannot_reinterpret_storage_or_boot_receipt_profiles(self):
        manifest = {
            "mode": "r03-network",
            "commit": "a" * 40,
            "source_sha256": "b" * 64,
        }
        raw = "PHI " + json.dumps(
            {
                "schema": 1,
                "seq": 0,
                "event": "boot",
                "mode": "r03-network",
                "commit": "a" * 40,
                "source_sha256": "b" * 64,
                "nonce": "c" * 32,
            }
        )
        with self.assertRaises(ValueError):
            verify(raw, manifest, "c" * 32, "network", 33, False)
        with self.assertRaises(ValueError):
            verify(
                raw,
                manifest,
                "c" * 32,
                "network",
                33,
                False,
                boot_profile="normal",
                network_profile=True,
            )


if __name__ == "__main__":
    unittest.main()
