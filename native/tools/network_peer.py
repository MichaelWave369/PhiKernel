"""Bounded local Ethernet test peer, independent of the Rust packet codec.

Guest output comes only from QEMU's real VirtIO socket backend. Host-generated
reply and malformed frames are explicitly test inputs, never native execution.
No listening socket, TAP, host NIC, DNS lookup or external network is used.
"""

import hashlib
import json
from pathlib import Path
import socket
import struct
import threading

GUEST_MAC = bytes.fromhex("525400369001")
PEER_MAC = bytes.fromhex("020000000001")
GUEST = bytes((192, 0, 2, 2))
PEER = bytes((192, 0, 2, 1))
LOCAL_PORT = 3690
PEER_PORT = 3691

# Exact IPv6 MLDv1 startup report observed in the Ubuntu 24.04 / OVMF
# CI failure (artifact 15330373315). No native IPv6 support is claimed.
# Only the first captured frame may match this fixed control artifact.
STARTUP_MLD = bytes.fromhex(
    "3333ff36900152540036900186dd6000000000200001"
    "00000000000000000000000000000000"
    "ff0200000000000000000001ff369001"
    "3a000502000001008300603400000000"
    "ff0200000000000000000001ff369001"
)


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    value = sum(struct.unpack("!" + str(len(data) // 2) + "H", data))
    while value >> 16:
        value = (value & 65535) + (value >> 16)
    return value ^ 65535


def arp(reply: bool, *, wrong_target=False) -> bytes:
    destination = GUEST_MAC if reply else bytes([255]) * 6
    body = struct.pack(
        "!HHBBH6s4s6s4s",
        1,
        0x0800,
        6,
        4,
        2 if reply else 1,
        PEER_MAC,
        PEER,
        GUEST_MAC if reply else bytes(6),
        bytes((192, 0, 2, 99)) if wrong_target else GUEST,
    )
    return (destination + PEER_MAC + struct.pack("!H", 0x0806) + body).ljust(60, b"\0")


def udp(payload: bytes, *, bad_checksum=False, wrong_port=False) -> bytes:
    size = 8 + len(payload)
    header = struct.pack("!HHHH", PEER_PORT, LOCAL_PORT + int(wrong_port), size, 0)
    c = (
        checksum(
            PEER + GUEST + bytes((0, 17)) + struct.pack("!H", size) + header + payload
        )
        or 65535
    )
    header = header[:6] + struct.pack("!H", c ^ int(bad_checksum))
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + size, 9, 0x4000, 64, 17, 0, PEER, GUEST
    )
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return (
        GUEST_MAC + PEER_MAC + struct.pack("!H", 0x0800) + ip + header + payload
    ).ljust(60, b"\0")


def echo_reply(payload: bytes, sequence: int, *, bad_checksum=False, wrong_sequence=False) -> bytes:
    message = struct.pack("!BBHHH", 0, 0, 0, 0x3690, sequence ^ int(wrong_sequence)) + payload
    c = checksum(message) ^ int(bad_checksum)
    message = message[:2] + struct.pack("!H", c) + message[4:]
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(message), 9, 0x4000, 64, 1, 0, PEER, GUEST)
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return (GUEST_MAC + PEER_MAC + b"\x08\x00" + ip + message).ljust(60, b"\0")


def parse_guest(frame: bytes) -> tuple[str, bytes]:
    if not 60 <= len(frame) <= 512 or frame[6:12] != GUEST_MAC:
        raise ValueError("unbounded guest frame or source MAC")
    kind = frame[12:14]
    if kind == b"\x08\x06":
        if (
            len(frame) < 42
            or frame[14:20] != b"\x00\x01\x08\x00\x06\x04"
            or frame[22:28] != GUEST_MAC
            or frame[28:32] != GUEST
            or frame[38:42] != PEER
        ):
            raise ValueError("guest ARP tuple differs")
        operation = struct.unpack_from("!H", frame, 20)[0]
        if operation == 1 and frame[:6] == bytes([255]) * 6:
            return "ARP_REQUEST", b""
        if operation == 2 and frame[:6] == PEER_MAC and frame[32:38] == PEER_MAC:
            return "ARP_REPLY", b""
        raise ValueError("unexpected guest ARP operation")
    if (
        kind != b"\x08\x00"
        or frame[:6] != PEER_MAC
        or frame[14] != 0x45
        or frame[23] not in (1, 17)
    ):
        raise ValueError("unexpected guest Ethernet/IP packet")
    size = struct.unpack_from("!H", frame, 16)[0]
    if (
        size < 28
        or size + 14 > len(frame)
        or checksum(frame[14:34])
        or frame[26:30] != GUEST
        or frame[30:34] != PEER
        or struct.unpack_from("!H", frame, 20)[0] & 0xBFFF
        or frame[22] == 0
    ):
        raise ValueError("invalid guest IPv4")
    if frame[23] == 1:
        message = frame[34 : 14 + size]
        if (
            not 9 <= len(message) <= 392
            or message[:2] != b"\x08\x00"
            or checksum(message)
            or struct.unpack_from("!HH", message, 4) != (0x3690, 2)
        ):
            raise ValueError("invalid guest ICMP echo request")
        return "ICMP_ECHO_REQUEST", message[8:]
    source, target, length, c = struct.unpack_from("!HHHH", frame, 34)
    if (
        (source, target, length) != (LOCAL_PORT, PEER_PORT, size - 20)
        or c == 0
        or checksum(
            GUEST
            + PEER
            + bytes((0, 17))
            + struct.pack("!H", length)
            + frame[34 : 14 + size]
        )
    ):
        raise ValueError("invalid guest UDP")
    return "UDP", frame[42 : 14 + size]


def classify_guest(
    frame: bytes, allow_denied_dma: bool = False, *, first_frame: bool = False
) -> tuple[str, bytes]:
    # Preserve the narrowly identified startup control frame without responding
    # or crediting it as native traffic. All later IPv6 frames remain invalid.
    if first_frame and frame == STARTUP_MLD:
        return "STARTUP_MLD_ARTIFACT", b""
    # Some QEMU versions emit a zero-filled Ethernet frame after a denied DMA
    # read. Preserve that negative artifact; it never counts as valid traffic.
    if allow_denied_dma and frame == bytes(60):
        return "DMA_BLOCKED_ZERO_FRAME", b""
    return parse_guest(frame)


class Peer:
    def __init__(
        self,
        connection: socket.socket,
        out: Path,
        nonce: str,
        silent=False,
        allow_denied_dma=False,
    ):
        self.connection = connection
        self.out = out
        self.nonce = nonce
        self.silent = silent
        self.allow_denied_dma = allow_denied_dma
        self.error = None
        self.events = []
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.guest = []
        self.host = []

    def start(self):
        self.thread.start()

    def send(self, frame: bytes, label: str):
        if len(frame) > 2048:
            raise ValueError("peer input exceeds DMA buffer")
        self.connection.sendall(struct.pack("!I", len(frame)) + frame)
        self.host.append(frame)
        self.events.append(
            {
                "direction": "TEST_PEER_TO_GUEST",
                "kind": label,
                "bytes": len(frame),
                "sha256": hashlib.sha256(frame).hexdigest(),
            }
        )

    def run(self):
        self.connection.settimeout(0.2)
        buffer = bytearray()
        try:
            while not self.stop.is_set():
                try:
                    part = self.connection.recv(4096)
                except socket.timeout:
                    continue
                if not part:
                    break
                buffer.extend(part)
                if len(buffer) > 65536:
                    raise ValueError("unbounded Ethernet wire buffer")
                while len(buffer) >= 4:
                    n = struct.unpack_from("!I", buffer)[0]
                    if not 14 <= n <= 2048:
                        raise ValueError("invalid QEMU Ethernet framing")
                    if len(buffer) < 4 + n:
                        break
                    frame = bytes(buffer[4 : 4 + n])
                    del buffer[: 4 + n]
                    if len(self.guest) >= 64:
                        raise ValueError("unbounded native frame count")
                    self.guest.append(frame)
                    try:
                        kind, payload = classify_guest(
                            frame, self.allow_denied_dma, first_frame=len(self.guest) == 1
                        )
                    except ValueError:
                        self.events.append(
                            {
                                "direction": "QEMU_GUEST_TO_TEST_PEER",
                                "kind": "INVALID_GUEST_FRAME",
                                "bytes": len(frame),
                                "sha256": hashlib.sha256(frame).hexdigest(),
                            }
                        )
                        raise
                    self.events.append(
                        {
                            "direction": "QEMU_GUEST_TO_TEST_PEER",
                            "kind": kind,
                            "bytes": len(frame),
                            "sha256": hashlib.sha256(frame).hexdigest(),
                        }
                    )
                    if self.silent:
                        continue
                    if kind == "ARP_REQUEST":
                        self.send(arp(True, wrong_target=True), "BAD_ARP_TARGET")
                        self.send(arp(True), "ARP_REPLY")
                    elif kind == "UDP":
                        if payload != b"PHI-NATIVE-UDP04" + self.nonce.encode():
                            raise ValueError("native UDP payload/challenge mismatch")
                        self.send(arp(False), "ARP_REQUEST")
                        self.send(
                            (GUEST_MAC + PEER_MAC + b"\x88\xb5" + bytes(46)),
                            "UNKNOWN_ETHERTYPE",
                        )
                        self.send(udp(payload, bad_checksum=True), "BAD_UDP_CHECKSUM")
                        self.send(udp(payload, wrong_port=True), "WRONG_UDP_PORT")
                        self.send(udp(b""), "EMPTY_DATAGRAM_UNSUPPORTED")
                        reserved = bytearray(udp(payload))
                        reserved[20] |= 0x80
                        reserved[24:26] = bytes(2)
                        reserved[24:26] = struct.pack("!H", checksum(reserved[14:34]))
                        self.send(bytes(reserved), "RESERVED_IPV4_FLAG")
                        bad = bytearray(udp(payload))
                        bad[24] ^= 1
                        self.send(bytes(bad), "BAD_IPV4_CHECKSUM")
                        self.send(
                            (GUEST_MAC + PEER_MAC + b"\x08\x00" + bytes(600)),
                            "OVERSIZED_FOR_PROFILE",
                        )
                        self.send(udp(payload), "UDP_ECHO")
                    elif kind == "ICMP_ECHO_REQUEST":
                        if payload != b"PHI-NATIVE-ICMP4" + self.nonce.encode():
                            raise ValueError("native ICMP challenge mismatch")
                        self.send(echo_reply(payload, 2, bad_checksum=True), "BAD_ICMP_CHECKSUM")
                        self.send(echo_reply(payload, 2, wrong_sequence=True), "WRONG_ICMP_SEQUENCE")
                        self.send(echo_reply(payload, 2), "ICMP_ECHO_REPLY")
        except (OSError, ValueError) as error:
            if not self.stop.is_set():
                self.error = str(error)
        finally:
            self.out.mkdir(exist_ok=True, parents=True)

            def wire(values):
                return b"".join(struct.pack("!I", len(v)) + v for v in values)

            (self.out / "guest.frames").write_bytes(wire(self.guest))
            (self.out / "test-peer.frames").write_bytes(wire(self.host))
            (self.out / "peer.json").write_text(
                json.dumps(
                    {
                        "schema": "phikernel.native.network.test-peer.v1",
                        "kind": "LOCAL_TEST_PEER",
                        "events": self.events,
                        "error": self.error,
                        "external_network_used": False,
                        "host_replies_are_native_execution": False,
                    },
                    indent=2,
                )
                + "\n"
            )

    def finish(self):
        self.thread.join(timeout=2)
        if self.thread.is_alive():
            self.stop.set()
            self.thread.join(timeout=1)
        self.connection.close()
        if self.thread.is_alive():
            raise ValueError("test peer did not terminate")


def decode_wire(raw: bytes) -> list[bytes]:
    result = []
    at = 0
    while at < len(raw):
        if at + 4 > len(raw):
            raise ValueError("truncated Ethernet capture")
        size = struct.unpack_from("!I", raw, at)[0]
        at += 4
        if not 14 <= size <= 2048 or at + size > len(raw) or len(result) >= 64:
            raise ValueError("unbounded or truncated Ethernet capture")
        result.append(raw[at : at + size])
        at += size
    return result
