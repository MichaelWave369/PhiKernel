"""Host format checks only; these fixtures do not demonstrate kernel execution."""
from pathlib import Path
import struct
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from image import extract_efi, make_image, validate_pe


class ImageTests(unittest.TestCase):
    def test_closed_volume_detects_hidden_data_and_corruption(self):
        payload = b"fixture-only-nonexecutable"
        volume = make_image(payload)
        self.assertEqual(volume, make_image(payload))
        self.assertEqual(extract_efi(volume), payload)
        corrupt = bytearray(volume)
        corrupt[-1] = 1
        with self.assertRaises(ValueError):
            extract_efi(corrupt)

    def test_invalid_executable_and_volume_inputs(self):
        for data in (b"", b"Linux kernel", b"MZ" + b"\0" * 254):
            with self.assertRaises(ValueError):
                validate_pe(data)
        for data in (b"", b"a" * (8 * 1024 * 1024 + 1)):
            with self.assertRaises(ValueError):
                make_image(data)
        with self.assertRaises(ValueError):
            extract_efi(b"invalid image")

    def test_pe_architecture_subsystem_and_import_rejections(self):
        # Minimal format fixture, intentionally not bootable machine code.
        header = bytearray(512)
        header[:2] = b"MZ"
        struct.pack_into("<I", header, 60, 128)
        header[128:132] = b"PE\0\0"
        for offset, value in ((132, 0x8664), (152, 0x20B), (220, 10)):
            struct.pack_into("<H", header, offset, value)
        validate_pe(header)
        for offset, value in ((132, 0x14C), (152, 0x10B), (220, 3), (272, 1)):
            changed = bytearray(header)
            struct.pack_into("<H", changed, offset, value)
            with self.assertRaises(ValueError):
                validate_pe(changed)
