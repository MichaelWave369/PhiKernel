"""Deterministic FAT16 removable boot volume, containing only EFI/BOOT/BOOTX64.EFI.

Original implementation; no external filesystem code, host mounts, or disk tools.
This disposable VM volume has no installer or operator disk access.
"""
import struct

SECTOR = 512
SECTORS = 32768
CLUSTER = 4 * SECTOR
FAT_SECTORS = 32
ROOT_START = 1 + 2 * FAT_SECTORS
DATA_START = ROOT_START + 32


def entry(name: bytes, attributes: int, cluster: int, size: int = 0) -> bytes:
    if len(name) != 11:
        raise ValueError("8.3 directory entry required")
    result = bytearray(32)
    result[:11] = name
    result[11] = attributes
    # Stable valid DOS date: 1980-01-01, midnight.
    struct.pack_into("<HHHHHHHI", result, 14, 0, 0x21, 0x21, 0, 0, 0x21, cluster, size)
    return bytes(result)


def make_image(efi: bytes) -> bytes:
    if not efi or len(efi) > 8 * 1024 * 1024:
        raise ValueError("EFI image must be between 1 byte and 8 MiB")
    image = bytearray(SECTOR * SECTORS)
    image[:11] = b"\xeb\x3c\x90PHI369  "
    struct.pack_into("<HBHBHHBHHHII", image, 11,
                     SECTOR, 4, 1, 2, 512, SECTORS, 0xF8, FAT_SECTORS, 63, 255, 0, 0)
    struct.pack_into("<BBBI11s8s", image, 36, 0x80, 0, 0x29, 0x36900001,
                     b"PHIKERNEL  ", b"FAT16   ")
    image[510:512] = b"\x55\xaa"
    fat = bytearray(FAT_SECTORS * SECTOR)
    for cluster, value in [(0, 0xFFF8), (1, 0xFFFF), (2, 0xFFFF), (3, 0xFFFF)]:
        struct.pack_into("<H", fat, cluster * 2, value)
    clusters = (len(efi) + CLUSTER - 1) // CLUSTER
    for cluster in range(4, 4 + clusters):
        struct.pack_into("<H", fat, cluster * 2, cluster + 1 if cluster < 3 + clusters else 0xFFFF)
    for start in (SECTOR, (1 + FAT_SECTORS) * SECTOR):
        image[start:start + len(fat)] = fat
    root = ROOT_START * SECTOR
    image[root:root + 32] = entry(b"EFI        ", 0x10, 2)

    def directory(cluster, parent, child):
        offset = DATA_START * SECTOR + (cluster - 2) * CLUSTER
        data = entry(b".          ", 0x10, cluster) + entry(b"..         ", 0x10, parent) + child
        image[offset:offset + len(data)] = data

    directory(2, 0, entry(b"BOOT       ", 0x10, 3))
    directory(3, 2, entry(b"BOOTX64 EFI", 0x20, 4, len(efi)))
    start = DATA_START * SECTOR + 2 * CLUSTER
    image[start:start + len(efi)] = efi
    return bytes(image)


def extract_efi(image: bytes) -> bytes:
    """Verify this exact closed volume layout, including absence of hidden payloads."""
    if len(image) != SECTOR * SECTORS:
        raise ValueError("unexpected boot volume size")
    start = DATA_START * SECTOR + CLUSTER + 64
    directory_entry = image[start:start + 32]
    size = struct.unpack_from("<I", directory_entry, 28)[0]
    payload_start = DATA_START * SECTOR + 2 * CLUSTER
    efi = image[payload_start:payload_start + size]
    if make_image(efi) != image:
        raise ValueError("unexpected boot volume content or filesystem corruption")
    return efi


def validate_pe(efi: bytes) -> None:
    if len(efi) < 256 or efi[:2] != b"MZ":
        raise ValueError("not a PE boot executable")
    offset = struct.unpack_from("<I", efi, 60)[0]
    if offset + 96 > len(efi) or efi[offset:offset + 4] != b"PE\0\0":
        raise ValueError("invalid PE signature")
    if struct.unpack_from("<H", efi, offset + 4)[0] != 0x8664:
        raise ValueError("not an x86_64 image")
    if struct.unpack_from("<H", efi, offset + 24)[0] != 0x20B:
        raise ValueError("not PE32+")
    if struct.unpack_from("<H", efi, offset + 24 + 68)[0] != 10:
        raise ValueError("not an EFI application")
    # Import directory must be empty: no dynamic host/Linux runtime.
    if len(efi) < offset + 24 + 128:
        raise ValueError("truncated optional header")
    if struct.unpack_from("<II", efi, offset + 24 + 120) != (0, 0):
        raise ValueError("imported runtime is not permitted")
