"""Closed native network execution and actual Ethernet capture contract."""

import hashlib
from collections import Counter
from r03_verify import verify as native_verify, require
from network_peer import decode_wire, classify_guest, echo_reply

CASES = ("network", "driver-fault", "dma-fault", "network-no-peer")


def verify(
    raw: str,
    manifest: dict,
    nonce: str,
    case: str,
    returncode: int,
    timed_out: bool,
    peer: dict,
    guest_wire: bytes,
    host_wire: bytes,
    *,
    require_qi: bool = False,
) -> list[dict]:
    require(
        case in CASES and manifest["mode"] == "r03-network", "wrong network profile"
    )
    events = native_verify(
        raw, manifest, nonce, case, returncode, timed_out, network_profile=True, require_qi=require_qi
    )
    require(
        set(peer)
        == {
            "schema",
            "kind",
            "events",
            "error",
            "external_network_used",
            "host_replies_are_native_execution",
        }
        and peer["schema"] == "phikernel.native.network.test-peer.v1"
        and peer["kind"] == "LOCAL_TEST_PEER"
        and peer["error"] is None
        and peer["external_network_used"] is False
        and peer["host_replies_are_native_execution"] is False,
        "invalid test-peer scope",
    )
    guest = decode_wire(guest_wire)
    host = decode_wire(host_wire)
    parsed = [
        classify_guest(frame, case == "dma-fault", first_frame=index == 0)
        for index, frame in enumerate(guest)
    ]
    labels = Counter(kind for kind, _ in parsed)
    # The optional exact startup artifact cannot satisfy any native wire gate.
    startup_frames = labels.pop("STARTUP_MLD_ARTIFACT", 0)
    require(0 <= startup_frames <= 1, "unexpected startup control artifacts")
    denied_frames = labels.pop("DMA_BLOCKED_ZERO_FRAME", 0)
    require(
        0 <= denied_frames <= int(case == "dma-fault"),
        "unexpected DMA-denial wire artifacts",
    )
    expected = b"PHI-NATIVE-UDP04" + nonce.encode()
    echo_challenge = b"PHI-NATIVE-ICMP4" + nonce.encode()
    require(
        labels["ARP_REQUEST"] >= 1
        and all(data == expected for kind, data in parsed if kind == "UDP")
        and all(data == echo_challenge for kind, data in parsed if kind == "ICMP_ECHO_REQUEST"),
        "no real ARP transmission or wrong UDP challenge",
    )
    require(
        all(
            set(e) == {"direction", "kind", "bytes", "sha256"}
            and type(e["bytes"]) is int
            and type(e["kind"]) is str
            and type(e["direction"]) is str
            and type(e["sha256"]) is str
            for e in peer["events"]
        ),
        "invalid peer event fields",
    )
    outgoing = [
        e for e in peer["events"] if e["direction"] == "QEMU_GUEST_TO_TEST_PEER"
    ]
    incoming = [e for e in peer["events"] if e["direction"] == "TEST_PEER_TO_GUEST"]
    require(
        [e["kind"] for e in outgoing] == [kind for kind, _ in parsed],
        "guest frame labels differ from raw bytes",
    )
    require(
        len(outgoing) == len(guest)
        and len(incoming) == len(host)
        and len(outgoing) + len(incoming) == len(peer["events"]),
        "wire capture count mismatch",
    )
    for rows, frames in ((outgoing, guest), (incoming, host)):
        require(
            all(
                r["bytes"] == len(f) and r["sha256"] == hashlib.sha256(f).hexdigest()
                for r, f in zip(rows, frames)
            ),
            "wire capture identity mismatch",
        )
    reports = [e for e in events if e["event"] == "r03_user_report"]
    require(
        any(
            e["slot"] == 2
            and e["code"] == 0x430
            and e["a"]
            == int.from_bytes(hashlib.sha256(expected).digest()[:8], "little")
            and e["b"] == 48
            for e in reports
        ),
        "native application payload identity mismatch",
    )
    require(
        sum(
            e["slot"] == 1 and e["code"] == 0x442 and e["a"] == 102 and e["b"] == 48
            for e in reports
        )
        >= 2,
        "loopback delivery and orphaned datagram not exercised",
    )
    require(
        any(
            e["slot"] == 1 and e["code"] == 0x426 and e["a"] == 102 and e["b"] >= 384
            for e in reports
        ),
        "socket/data reclamation absent",
    )
    require(
        any(
            e["event"] == "r03_syscall_denied"
            and e["slot"] == 2
            and e["number"] == 4
            and e["result"] == -13
            for e in events
        ),
        "network client obtained raw frame authority",
    )
    require(
        any(e["slot"] == 3 and e["code"] == 0x410 for e in reports),
        "network permission probe absent",
    )
    require(
        sum(
            e["event"] == "r03_syscall_denied"
            and e["slot"] == 3
            and e["number"] == 3
            and e["result"] == -13
            for e in events
        )
        == 2,
        "guessed service endpoints bypassed route warrants",
    )
    if case == "network-no-peer":
        require(
            not host
            and labels["UDP"] == 0
            and labels["ICMP_ECHO_REQUEST"] == 0
            and labels["ARP_REPLY"] == 0
            and any(e["slot"] == 2 and e["code"] == 0x443 for e in reports)
            and any(
                e["event"] == "r03_wake" and e["kind"] == "IRQ_TIMEOUT" for e in events
            )
            and any(
                e["event"] == "r03_syscall_denied"
                and e["slot"] == 0
                and e["number"] == 5
                and e["result"] == -110
                for e in events
            ),
            "unresponsive peer did not cause bounded native I/O timeout",
        )
    else:
        require(
            labels == {"ARP_REQUEST": 1, "UDP": 1, "ARP_REPLY": 1, "ICMP_ECHO_REQUEST": 1}
            and any(e["slot"] == 2 and e["code"] == 0x444 and e["a"] == 1 and e["b"] == 48 for e in reports)
            and any(e["slot"] == 1 and e["code"] == 0x427 and e["a"] == 2 and e["b"] == 2 for e in reports)
            and any(e["slot"] == 2 and e["code"] == 0x441 for e in reports)
            and any(
                e["slot"] == 1 and e["code"] == 0x421 and e["a"] >= 7 and e["b"] == 2
                for e in reports
            )
            and any(
                e["slot"] == 0 and e["code"] == 0x404 and e["a"] >= 1 and e["b"] > 512
                for e in reports
            ),
            "missing Ethernet exchange, ARP reply, UDP reception or malformed-frame containment",
        )
        required = {
            "BAD_ARP_TARGET",
            "ARP_REPLY",
            "ARP_REQUEST",
            "UNKNOWN_ETHERTYPE",
            "BAD_UDP_CHECKSUM",
            "WRONG_UDP_PORT",
            "EMPTY_DATAGRAM_UNSUPPORTED",
            "RESERVED_IPV4_FLAG",
            "BAD_IPV4_CHECKSUM",
            "OVERSIZED_FOR_PROFILE",
            "UDP_ECHO",
            "BAD_ICMP_CHECKSUM",
            "WRONG_ICMP_SEQUENCE",
            "ICMP_ECHO_REPLY",
        }
        require(
            {e["kind"] for e in incoming} == required and len(incoming) == 14,
            "missing independent malformed packet injection",
        )
        require(
            host[-3:] == [
                echo_reply(echo_challenge, 2, bad_checksum=True),
                echo_reply(echo_challenge, 2, wrong_sequence=True),
                echo_reply(echo_challenge, 2),
            ]
            and [e["kind"] for e in incoming[-3:]] == [
                "BAD_ICMP_CHECKSUM", "WRONG_ICMP_SEQUENCE", "ICMP_ECHO_REPLY",
            ],
            "ICMP peer inputs differ from exact challenge and negative variants",
        )
    return events
