"""Independent bounded extraction of guest-created boot files; never mounts disks."""

import hashlib
from pathlib import Path
import struct

from boot_build import MAX_KERNEL, PART_BYTES
from r03_disk import inspect


def files(disk: Path) -> tuple[dict, dict[str, bytes]]:
    observation = inspect(disk)
    active = observation["active"]
    if active is None:
        return observation, {}
    data = disk.read_bytes()
    start = (active["sector"] + 1) * 512
    raw = data[start : start + active["snapshot_bytes"]]
    at = 64
    nodes = []
    for _ in range(32):
        length = struct.unpack_from("<I", raw, at + 16)[0]
        nodes.append(raw[at + 80 : at + 80 + length])
        at += 80 + length
    return observation, {
        path: nodes[item["inode"]]
        for path, item in active["entries"].items()
        if item["kind"] == 2
    }


def verify_slot(disk: Path, image: bytes, signature: bytes, *, complete=True) -> dict:
    observation, content = files(disk)
    entries = observation["active"]["entries"]
    if len(image) > MAX_KERNEL:
        raise ValueError("kernel image exceeds bounded slot")
    for path in ("/boot", "/boot/a"):
        e = entries.get(path)
        if e is None or (e["owner"], e["mode"], e["kind"]) != (0, 0o700, 1):
            raise ValueError("installer directory ownership or permissions differ")
    count = (len(image) + PART_BYTES - 1) // PART_BYTES if complete else 2
    for n in range(count):
        path = f"/boot/a/p{n:02}"
        e = entries.get(path)
        if (
            e is None
            or (e["owner"], e["mode"], e["kind"]) != (0, 0o600, 2)
            or content[path] != image[n * PART_BYTES : (n + 1) * PART_BYTES]
        ):
            raise ValueError("guest-staged kernel part or permissions differ")
    manifest = "/boot/a/manifest"
    if complete:
        e = entries.get(manifest)
        if (
            e is None
            or (e["owner"], e["mode"], e["kind"]) != (0, 0o600, 2)
            or content.get(manifest) != signature
        ):
            raise ValueError("final signed manifest was not committed exactly")
    elif manifest in entries or any(
        f"/boot/a/p{n:02}" in entries for n in range(2, 10)
    ):
        raise ValueError("interrupted install published a manifest or later parts")
    return {
        "schema": "phikernel.native.boot.slot-observation.v1",
        "slot": "a",
        "committed_parts": count,
        "manifest_published": complete,
        "image_sha256": hashlib.sha256(image).hexdigest() if complete else None,
        "manifest_sha256": hashlib.sha256(signature).hexdigest() if complete else None,
        "generation": observation["active"]["generation"],
        "transaction_uid": observation["active"]["transaction_uid"],
        "recovered_data_is_authority": False,
    }
