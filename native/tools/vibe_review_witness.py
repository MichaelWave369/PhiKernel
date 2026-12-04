"""CI-only bridge witness using real pinned Vibe and PhiOS producers.

Ephemeral signing key is for this host test, never a kernel trust root.
No production signing service, loader, or runtime grant is introduced.
"""
import argparse
import hashlib
import json
import struct
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from phios.covenant.models import canonical_sha256
from phios.mandala import AuthoritativeAuthorityEvent, AuthorityEventKind
from phios.vibe_native_admission import VIBE_NATIVE_REVIEW_PERMISSION, VibeNativeReviewPolicy
from phios.vibe_native_approval import (
    VibeApprovalError, issue_vibe_native_approval, evaluate_authenticated_vibe_review,
)

DOMAIN = b"PHI-VIBE-REV-V1\0"
START = "2026-12-03T19:00:00+00:00"
NOW = "2026-12-03T19:01:00+00:00"
PERMISSION = VIBE_NATIVE_REVIEW_PERMISSION


def sha(data):
    return hashlib.sha256(data).hexdigest()


def seconds(timestamp):
    value = datetime.fromisoformat(timestamp)
    if value.microsecond or value.tzinfo is None:
        raise ValueError("expected whole-second UTC observation")
    return int(value.timestamp())


def witness(root):
    source, contract, artifact = (
        (root / name).read_bytes()
        for name in ("project/intent.vibe", "contract.txt", "project/src/lib.rs")
    )
    verifier = root / "verifier"
    policy = VibeNativeReviewPolicy(
        sha(verifier.read_bytes()), ((sha(contract), sha(artifact)),)
    )
    grant = AuthoritativeAuthorityEvent(
        event_id="fixture-grant", sequence=1, kind=AuthorityEventKind.GRANT,
        permission=PERMISSION, authority_source="ci:fixture", effective_at=START,
    )
    kwargs = dict(
        policy=policy, verifier_path=verifier, principal_id="si:fixture",
        operator_id="operator:fixture", operator_key=b"k" * 32,
        ceiling=(PERMISSION,), events=(grant,),
    )
    approval = issue_vibe_native_approval(
        source, contract, artifact, **kwargs, approved_at=START, operator_confirmed=True,
    )
    receipt = evaluate_authenticated_vibe_review(
        source, contract, artifact, **kwargs, approval=approval, evaluated_at=NOW,
    )
    if receipt["decision"] != "AUTHENTICATED_REVIEW_ELIGIBLE" or receipt["operator_hmac_verified"] is not True:
        raise ValueError("actual authenticated PhiOS review required")
    for field in ("candidate_executed", "kernel_admitted", "ledger_write_performed",
                  "operational_authority", "action_authority", "execution_authority",
                  "source_semantics_independently_verified", "publisher_signature_verified"):
        if receipt[field] is not False:
            raise ValueError("unexpected authority or verification promotion")
    body = dict(receipt)
    claimed = body.pop("receipt_sha256")
    if claimed != canonical_sha256(body):
        raise ValueError("receipt digest mismatch")
    fields = (
        "source_sha256", "contract_sha256", "artifact_sha256", "approval_sha256",
        "review_receipt_sha256", "policy_sha256", "current_epoch_sha256",
        "receipt_sha256", "approved_epoch_sha256",
    )
    if tuple(receipt[f] for f in fields[:3]) != tuple(map(sha, (source, contract, artifact))):
        raise ValueError("actual evidence mismatch")
    payload = struct.pack(
        "<8sIIQQ", b"PHIVREV1", 1, 0,
        seconds(receipt["evaluated_at"]), seconds(receipt["expires_at"]),
    ) + b"".join(bytes.fromhex(receipt[field]) for field in fields)
    if len(payload) != 320:
        raise ValueError("unexpected wire size")
    key = Ed25519PrivateKey.generate()
    (root / "review.bin").write_bytes(payload + key.sign(DOMAIN + payload))
    (root / "evidence.pub").write_bytes(key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    for filename, field in (("receipt.sha256", "receipt_sha256"),
                            ("epoch.sha256", "current_epoch_sha256"),
                            ("policy.sha256", "policy_sha256")):
        (root / filename).write_bytes(bytes.fromhex(receipt[field]))
    (root / "time.bin").write_bytes(struct.pack("<Q", seconds(NOW)))
    (root / "review.json").write_text(json.dumps(receipt, sort_keys=True) + "\n")
    # Separate ephemeral request signer: never a production execution grant.
    lease_key = Ed25519PrivateKey.generate()
    boot = hashlib.sha256(b"ci:single-boot-session").digest()
    actor = hashlib.sha256(receipt["principal_id"].encode("utf-8")).digest()
    issued = seconds(NOW)
    expires = min(issued + 30, seconds(receipt["expires_at"]))
    lease_body = struct.pack("<8sIIQQQ", b"PHIVLS01", 1, 1, issued, expires, 1)
    lease_body += b"".join((
        boot, actor, bytes.fromhex(receipt["receipt_sha256"]),
        bytes.fromhex(receipt["current_epoch_sha256"]), bytes.fromhex(receipt["policy_sha256"]),
        hashlib.sha256(artifact).digest(), hashlib.sha256((root / "review.bin").read_bytes()).digest(),
    ))
    if len(lease_body) != 264:
        raise ValueError("unexpected request lease size")
    (root / "lease.bin").write_bytes(lease_body + lease_key.sign(b"PHI-VIBE-LEASE1\0" + lease_body))
    (root / "lease.pub").write_bytes(lease_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    (root / "boot.bin").write_bytes(boot)
    (root / "actor.bin").write_bytes(actor)

    revoke = AuthoritativeAuthorityEvent(
        event_id="fixture-revoke", sequence=2, kind=AuthorityEventKind.REVOKE,
        permission=PERMISSION, authority_source="ci:fixture", effective_at=NOW,
    )
    kwargs["events"] += (revoke,)
    try:
        evaluate_authenticated_vibe_review(
            source, contract, artifact, **kwargs, approval=approval, evaluated_at=NOW,
        )
    except VibeApprovalError:
        pass
    else:
        raise ValueError("revoked host review was accepted")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--witness", required=True, type=Path)
    witness(parser.parse_args().witness)
