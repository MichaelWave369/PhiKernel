"""Strict independent validation of the bounded secondary NIC TX experiment."""
from network_peer import STARTUP_MLD

def verify_wire(raw: bytes, nonce: str) -> None:
    if len(raw) > 4096:
        raise ValueError("unbounded secondary wire transcript")
    at = 0
    frames = []
    while at < len(raw):
        if len(raw) - at < 4:
            raise ValueError("truncated socket frame header")
        size = int.from_bytes(raw[at:at+4], "big")
        at += 4
        if not 14 <= size <= 512 or at + size > len(raw):
            raise ValueError("invalid socket frame length")
        frames.append(raw[at:at+size])
        at += size
    if frames and frames[0] == STARTUP_MLD:
        frames.pop(0)
    cookie = int(nonce[:8], 16) & 0x3fffffff
    expected = (bytes.fromhex("02000000000152540036900188b5") + b"PHI-NIC-EXEC"
                + cookie.to_bytes(8, "little")).ljust(60, b"\0")
    if frames != [expected]:
        raise ValueError("missing, duplicate or incorrect secondary challenge frame")
