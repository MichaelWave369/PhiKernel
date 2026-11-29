"""Independent, read-only decoder of native R0.3 filesystem evidence.

This decoder does not mount host volumes or create guest filesystem contents.
Only the guest filesystem service creates normal test data.
"""

import hashlib
from pathlib import Path
import struct

DISK_BYTES = 32 * 1024 * 1024
BANKS = (64, 4096)
MAX_SNAPSHOT = 64 + 32 * (80 + 32768)


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def decode_snapshot(raw: bytes) -> dict:
    if len(raw) < 64 or raw[:8] != b"PHIFS003" or any(raw[36:64]):
        raise ValueError("invalid filesystem snapshot header")
    (generation,) = struct.unpack_from("<Q", raw, 8)
    (uid,) = struct.unpack_from("<I", raw, 32)
    if generation == 0:
        raise ValueError("zero filesystem generation")
    nodes = []
    at = 64
    for index in range(32):
        header = raw[at : at + 80]
        if len(header) != 80 or any(header[6:8] + header[20:24] + header[72:80]):
            raise ValueError("invalid inode encoding")
        kind, length, mode, parent = struct.unpack_from("<BBHH", header)
        inode_generation, owner, size = struct.unpack_from("<III", header, 8)
        if (
            kind not in (0, 1, 2)
            or mode > 0o777
            or length > 48
            or size > 32768
            or (kind != 2 and size)
        ):
            raise ValueError("invalid inode bounds")
        name_bytes = header[24:72]
        if any(name_bytes[length:]):
            raise ValueError("noncanonical inode name")
        try:
            name = name_bytes[:length].decode("ascii")
        except UnicodeError as error:
            raise ValueError("invalid inode name") from error
        data = raw[at + 80 : at + 80 + size]
        if len(data) != size:
            raise ValueError("truncated file")
        if kind and inode_generation == 0:
            raise ValueError("unversioned live inode")
        if kind == 0 and (mode or parent or owner or length or size):
            raise ValueError("uncleared free inode")
        if (
            index
            and kind
            and (
                not name
                or name in (".", "..")
                or any(ord(c) < 33 or ord(c) > 126 or c == "/" for c in name)
            )
        ):
            raise ValueError("invalid path component")
        nodes.append(
            {
                "kind": kind,
                "name": name,
                "mode": mode,
                "parent": parent,
                "generation": inode_generation,
                "owner": owner,
                "data": data,
            }
        )
        at += 80 + size
    if (
        at != len(raw)
        or nodes[0]["kind"] != 1
        or nodes[0]["name"]
        or nodes[0]["parent"]
    ):
        raise ValueError("invalid root or trailing snapshot bytes")
    paths = {}
    for index, node in enumerate(nodes):
        if node["kind"] == 0:
            continue
        current = index
        parts = []
        seen = set()
        while current:
            if current in seen or current >= 32 or len(seen) >= 8:
                raise ValueError("cyclic or deep directory graph")
            seen.add(current)
            part = nodes[current]
            parts.append(part["name"])
            current = part["parent"]
            if current >= 32 or nodes[current]["kind"] != 1:
                raise ValueError("invalid parent directory")
        path = "/" + "/".join(reversed(parts))
        if path in paths:
            raise ValueError("duplicate directory entry")
        paths[path] = {
            "inode": index,
            "kind": node["kind"],
            "mode": node["mode"],
            "owner": node["owner"],
            "inode_generation": node["generation"],
            "bytes": len(node["data"]),
            "sha256": sha(node["data"]),
        }
    return {
        "generation": generation,
        "transaction": raw[16:32].hex(),
        "transaction_uid": uid,
        "entries": paths,
    }


def inspect(path: Path) -> dict:
    disk = path.read_bytes()
    if len(disk) != DISK_BYTES:
        raise ValueError("reference disk must be exactly 32 MiB")
    banks = []
    for sector in BANKS:
        header = disk[sector * 512 : (sector + 1) * 512]
        result = {"sector": sector, "status": "BLANK"}
        if any(header):
            try:
                if (
                    header[:8] != b"PHIFSC03"
                    or any(header[72:480])
                    or hashlib.sha256(header[:480]).digest() != header[480:]
                ):
                    raise ValueError("invalid commit sector")
                generation, length = struct.unpack_from("<QQ", header, 8)
                if not 64 <= length <= MAX_SNAPSHOT:
                    raise ValueError("snapshot length exceeds bound")
                raw = disk[(sector + 1) * 512 : (sector + 1) * 512 + length]
                if hashlib.sha256(raw).digest() != header[24:56]:
                    raise ValueError("snapshot digest mismatch")
                snapshot = decode_snapshot(raw)
                if (
                    snapshot["generation"] != generation
                    or snapshot["transaction"] != header[56:72].hex()
                ):
                    raise ValueError("snapshot identity mismatch")
                result.update(
                    status="VALID",
                    snapshot_sha256=sha(raw),
                    snapshot_bytes=length,
                    **snapshot,
                )
            except ValueError as error:
                result.update(status="CORRUPT", error=str(error))
        banks.append(result)
    valid = [bank for bank in banks if bank["status"] == "VALID"]
    active = max(valid, key=lambda bank: bank["generation"]) if valid else None
    if (
        len(valid) == 2
        and valid[0]["generation"] == valid[1]["generation"]
        and valid[0]["snapshot_sha256"] != valid[1]["snapshot_sha256"]
    ):
        raise ValueError("equivocal filesystem roots")
    return {
        "schema": "phikernel.native.r03.disk-observation.v1",
        "disk_sha256": sha(disk),
        "bytes": len(disk),
        "banks": banks,
        "active": active,
        "contains_corruption": any(bank["status"] == "CORRUPT" for bank in banks),
        "recovered_data_is_authority": False,
    }


def assert_user_data(
    observation: dict,
    seed: str,
    generation: int | None = None,
    *,
    transaction_uids: tuple[int, ...] = (1001,),
) -> None:
    active = observation["active"]
    if active is None or (
        generation is not None and active["generation"] != generation
    ):
        raise ValueError("missing expected committed filesystem generation")
    payload = (
        bytes(index ^ ord(seed[index % len(seed)]) for index in range(256))
        + bytes(44)
        + b"tail"
    )
    file = active["entries"].get("/notes/durable.bin")
    directory = active["entries"].get("/notes")
    if file is None or (file["owner"], file["mode"], file["bytes"], file["sha256"]) != (
        1001,
        0o640,
        304,
        sha(payload),
    ):
        raise ValueError("guest-created binary file or permissions differ")
    if directory is None or (
        directory["owner"],
        directory["mode"],
        directory["kind"],
    ) != (1001, 0o700, 1):
        raise ValueError("guest-created directory metadata differs")
    if (
        active["transaction_uid"] not in transaction_uids
        or "/notes/uncommitted" in active["entries"]
        or "/notes/aborted" in active["entries"]
    ):
        raise ValueError("transaction ownership or atomicity differs")
