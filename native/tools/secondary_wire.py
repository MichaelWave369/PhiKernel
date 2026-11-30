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


# Independent isolated challenge peer. The guest cannot derive the random
# 128-bit challenge from boot configuration or the initial transmitted frame.
import threading
import socket

def _packet(frame: bytes) -> bytes:
    return len(frame).to_bytes(4, "big") + frame

def _frames(raw: bytes) -> list[bytes]:
    if len(raw) > 4096:
        raise ValueError("unbounded secondary transcript")
    frames = []
    at = 0
    while at < len(raw):
        if len(raw)-at < 4:
            raise ValueError("truncated frame length")
        size = int.from_bytes(raw[at:at+4], "big")
        at += 4
        if not 14 <= size <= 512 or at+size > len(raw):
            raise ValueError("invalid frame length")
        frames.append(raw[at:at+size])
        at += size
    return frames

def _exchange_frames(nonce: str, challenge: bytes) -> tuple[bytes, bytes, bytes]:
    if len(challenge) != 16:
        raise ValueError("wrong challenge length")
    cookie = (int(nonce[:8], 16) & 0x3fffffff).to_bytes(8, "little")
    tx = bytes.fromhex("02000000000152540036900188b5")
    rx = bytes.fromhex("52540036900102000000000188b5")
    return ((tx + b"PHI-NIC-EXEC" + cookie).ljust(60, b"\0"),
            (rx + b"PHI-NIC-RESP" + cookie + challenge).ljust(60, b"\0"),
            (tx + b"PHI-NIC-ACK!" + cookie + challenge).ljust(60, b"\0"))

def verify_exchange(raw: bytes, inbound: bytes, nonce: str, events: list[dict]) -> None:
    sent = _frames(inbound)
    if len(sent) != 1 or len(sent[0]) != 60:
        raise ValueError("missing single host challenge")
    challenge = sent[0][34:50]
    hello, reply, ack = _exchange_frames(nonce, challenge)
    actual = _frames(raw)
    if actual and actual[0] == STARTUP_MLD:
        actual.pop(0)
    if sent != [reply] or actual != [hello, ack]:
        raise ValueError("wrong, missing or duplicated exchange frame")
    expected = tuple(int.from_bytes(challenge[i:i+8], "little") for i in (0,8))
    reports = [e for e in events if e.get("event") == "r03_user_report"
               and e.get("slot") == 8 and e.get("code") in (0x4e1,0x4e2)]
    if [e["code"] for e in reports] != [0x4e1,0x4e2] or any(
        (e["a"],e["b"]) != expected for e in reports
    ):
        raise ValueError("ring-3 reports do not match host challenge")

class ExchangePeer(threading.Thread):
    def __init__(self, sock: socket.socket, nonce: str, challenge: bytes, out):
        super().__init__(daemon=True)
        self.sock = sock
        self.hello, self.reply, self.ack = _exchange_frames(nonce, challenge)
        self.out = out
        self.error = None

    def run(self):
        raw = bytearray()
        inbound = bytearray()
        cursor = 0
        seen = 0
        try:
            self.sock.settimeout(65)
            while True:
                part = self.sock.recv(4097-len(raw))
                if not part:
                    break
                raw.extend(part)
                if len(raw) > 4096:
                    raise ValueError("unbounded secondary peer data")
                while len(raw)-cursor >= 4:
                    size = int.from_bytes(raw[cursor:cursor+4], "big")
                    if not 14 <= size <= 512:
                        raise ValueError("invalid secondary frame size")
                    if len(raw)-cursor < size+4:
                        break
                    frame = bytes(raw[cursor+4:cursor+4+size])
                    cursor += size+4
                    if cursor == size+4 and frame == STARTUP_MLD:
                        continue
                    if seen == 0 and frame == self.hello:
                        packet = _packet(self.reply)
                        self.sock.sendall(packet)
                        inbound.extend(packet)
                    elif seen != 1 or frame != self.ack:
                        raise ValueError("unexpected secondary frame")
                    seen += 1
            if cursor != len(raw) or seen != 2:
                raise ValueError("incomplete secondary exchange")
        except (OSError, ValueError) as exc:
            self.error = str(exc)
        finally:
            (self.out / "secondary-wire.bin").write_bytes(raw)
            (self.out / "secondary-inbound.bin").write_bytes(inbound)


def classify_service_guest(guest: list[bytes], *, verified_dma_retirement: bool = False,
                           verified_dma_restart: bool = False):
    from network_peer import classify_guest
    if verified_dma_retirement and verified_dma_restart:
        raise ValueError("mixed DMA wire profiles")
    parsed = [classify_guest(frame, allow_denied_dma=verified_dma_retirement or verified_dma_restart,
                             first_frame=i == 0) for i,frame in enumerate(guest)]
    blocked = [i for i, (kind, _) in enumerate(parsed) if kind == "DMA_BLOCKED_ZERO_FRAME"]
    # Terminal retirement comes after the successful exchange. Restart
    # injects before the first ARP; allow only that exact negative prefix,
    # following the optional first firmware startup MLD artifact.
    prefix = int(bool(parsed) and parsed[0][0] == "STARTUP_MLD_ARTIFACT")
    expected = prefix if verified_dma_restart else len(parsed)-1
    if blocked and blocked != [expected]:
        raise ValueError("duplicate or misplaced blocked DMA artifact")
    return parsed, len(blocked)


def verify_service_wire(raw: bytes, inbound: bytes, peer: dict, nonce: str, *,
                        verified_dma_retirement: bool = False,
                        verified_dma_restart: bool = False) -> int:
    import hashlib
    from network_peer import decode_wire, echo_reply, udp
    guest, host = decode_wire(raw), decode_wire(inbound)
    parsed, blocked = classify_service_guest(guest, verified_dma_retirement=verified_dma_retirement,
                                             verified_dma_restart=verified_dma_restart)
    if parsed and parsed[0][0] == "STARTUP_MLD_ARTIFACT":
        native = parsed[1:]
    else:
        native = parsed
    # Negative emulator artifacts are never successful traffic.
    if blocked:
        native = native[1:] if verified_dma_restart else native[:-1]
    udp_challenge = b"PHI-NATIVE-UDP04" + nonce.encode()
    icmp_challenge = b"PHI-NATIVE-ICMP4" + nonce.encode()
    if native != [("ARP_REQUEST",b""),("UDP",udp_challenge),("ARP_REPLY",b""),
                  ("ICMP_ECHO_REQUEST",icmp_challenge)]:
        raise ValueError("incorrect dual-service wire exchange")
    if peer.get("error") is not None or peer.get("external_network_used") is not False or peer.get("host_replies_are_native_execution") is not False:
        raise ValueError("invalid dual-service peer scope")
    outgoing = [e for e in peer["events"] if e["direction"] == "QEMU_GUEST_TO_TEST_PEER"]
    incoming = [e for e in peer["events"] if e["direction"] == "TEST_PEER_TO_GUEST"]
    expected_inputs = ["BAD_ARP_TARGET","ARP_REPLY","ARP_REQUEST","UNKNOWN_ETHERTYPE",
                       "BAD_UDP_CHECKSUM","WRONG_UDP_PORT","EMPTY_DATAGRAM_UNSUPPORTED",
                       "RESERVED_IPV4_FLAG","BAD_IPV4_CHECKSUM","OVERSIZED_FOR_PROFILE",
                       "UDP_ECHO","BAD_ICMP_CHECKSUM","WRONG_ICMP_SEQUENCE","ICMP_ECHO_REPLY"]
    if ([e["kind"] for e in outgoing] != [k for k,_ in parsed]
        or [e["kind"] for e in incoming] != expected_inputs or len(host) != 14
        or len(outgoing)+len(incoming) != len(peer["events"])):
        raise ValueError("missing dual-service input/output evidence")
    if verified_dma_restart and blocked:
        zero_at = next(i for i,e in enumerate(peer["events"]) if e["kind"] == "DMA_BLOCKED_ZERO_FRAME")
        if any(e["direction"] == "TEST_PEER_TO_GUEST" for e in peer["events"][:zero_at]):
            raise ValueError("blocked DMA artifact after host protocol input")
    for rows, frames in ((outgoing,guest),(incoming,host)):
        if len(rows) != len(frames) or any(e["bytes"] != len(frame) or e["sha256"] != hashlib.sha256(frame).hexdigest() for e,frame in zip(rows,frames)):
            raise ValueError("dual-service wire identity mismatch")
    if udp(udp_challenge) not in host or host[-3:] != [
        echo_reply(icmp_challenge,2,bad_checksum=True),
        echo_reply(icmp_challenge,2,wrong_sequence=True),
        echo_reply(icmp_challenge,2)
    ]:
        raise ValueError("missing exact UDP and ICMP peer replies")
    return blocked
