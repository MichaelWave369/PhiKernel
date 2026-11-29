"""Original deterministic closed FAT16 layout for the signed loader reference."""

from image import SECTOR, SECTORS, CLUSTER, FAT_SECTORS, ROOT_START, DATA_START, entry
import struct

PATHS = {
    "EFI/BOOT/BOOTX64.EFI": b"BOOTX64 EFI",
    "EFI/PHI/KERNEL.EFI": b"KERNEL  EFI",
    "EFI/PHI/KERNEL.SIG": b"KERNEL  SIG",
    "EFI/PHI/RECOVER.EFI": b"RECOVER EFI",
    "EFI/PHI/RECOVER.SIG": b"RECOVER SIG",
}


def make_boot_volume(files: dict[str, bytes]) -> bytes:
    if set(files) != set(PATHS):
        raise ValueError("closed boot volume payloads required")
    return _volume(files)


def make_recovery_volume(files: dict[str, bytes]) -> bytes:
    if set(files) != {
        "EFI/BOOT/BOOTX64.EFI",
        "EFI/PHI/RECOVER.EFI",
        "EFI/PHI/RECOVER.SIG",
    }:
        raise ValueError("independent recovery payloads required")
    return _volume(files)


def _volume(files: dict[str, bytes]) -> bytes:
    if any(not data or len(data) > 1024 * 1024 for data in files.values()):
        raise ValueError("bounded boot volume payloads required")
    image = bytearray(SECTOR * SECTORS)
    image[:11] = b"\xeb\x3c\x90PHI369  "
    struct.pack_into(
        "<HBHBHHBHHHII",
        image,
        11,
        SECTOR,
        4,
        1,
        2,
        512,
        SECTORS,
        0xF8,
        FAT_SECTORS,
        63,
        255,
        0,
        0,
    )
    struct.pack_into(
        "<BBBI11s8s", image, 36, 0x80, 0, 0x29, 0x36900004, b"PHIBOOT    ", b"FAT16   "
    )
    image[510:512] = b"\x55\xaa"
    fat = bytearray(FAT_SECTORS * SECTOR)
    for cluster, value in (
        (0, 0xFFF8),
        (1, 0xFFFF),
        (2, 0xFFFF),
        (3, 0xFFFF),
        (4, 0xFFFF),
    ):
        struct.pack_into("<H", fat, cluster * 2, value)
    next_cluster = 5
    allocated = {}
    for path in PATHS:
        if path not in files:
            continue
        data = files[path]
        count = (len(data) + CLUSTER - 1) // CLUSTER
        first = next_cluster
        if first + count >= len(fat) // 2:
            raise ValueError("boot volume full")
        for cluster in range(first, first + count):
            struct.pack_into(
                "<H",
                fat,
                cluster * 2,
                cluster + 1 if cluster < first + count - 1 else 0xFFFF,
            )
        start = DATA_START * SECTOR + (first - 2) * CLUSTER
        image[start : start + len(data)] = data
        allocated[path] = (first, len(data))
        next_cluster += count

    def directory(cluster, parent, entries):
        offset = DATA_START * SECTOR + (cluster - 2) * CLUSTER
        raw = (
            entry(b".          ", 0x10, cluster)
            + entry(b"..         ", 0x10, parent)
            + b"".join(entries)
        )
        image[offset : offset + len(raw)] = raw

    image[ROOT_START * SECTOR : ROOT_START * SECTOR + 32] = entry(
        b"EFI        ", 0x10, 2
    )
    directory(2, 0, [entry(b"BOOT       ", 0x10, 3), entry(b"PHI        ", 0x10, 4)])
    directory(
        3,
        2,
        [
            entry(
                PATHS["EFI/BOOT/BOOTX64.EFI"], 0x20, *allocated["EFI/BOOT/BOOTX64.EFI"]
            )
        ],
    )
    directory(
        4,
        2,
        [
            entry(PATHS[path], 0x20, *allocated[path])
            for path in PATHS
            if path in allocated and path.startswith("EFI/PHI/")
        ],
    )
    for start in (SECTOR, (1 + FAT_SECTORS) * SECTOR):
        image[start : start + len(fat)] = fat
    return bytes(image)


def verify_boot_volume(image: bytes, files: dict[str, bytes]) -> None:
    if image != make_boot_volume(files):
        raise ValueError("boot volume payload/layout mismatch")
