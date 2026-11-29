"""Build an authenticated loader, two original kernels and independent recovery.

The development key is public. This reference does not establish production
publisher custody, Secure Boot, an honest firmware, or physical qualification.
"""

import argparse
import hashlib
import json
import os
import shutil
from pathlib import Path
import subprocess
import tempfile

from build import NATIVE, REPO, RUST, TARGET, build, run, source_files
from boot_volume import make_boot_volume, make_recovery_volume, verify_boot_volume
from contracts import strict_json
from image import validate_pe
from r03_deps import prepare
from r03_userspace import SEED, sign_manifest
from run import digest, verify_artifacts
from sbom import write_sbom

PROFILES = {
    "kernel1": "r03-kernel-v1",
    "kernel2": "r03-kernel-v2",
    "recovery": "r03-boot-recovery",
}
MAX_KERNEL = 320 * 1024
PART_BYTES = 32768


def channel(recovery=False):
    return hashlib.sha256(
        b"PhiKernel independent recovery channel v4"
        if recovery
        else b"PhiKernel authenticated kernel channel v4"
    ).digest()


def authenticate(raw: bytes, image: bytes, epoch: int, recovery=False) -> None:
    """Independent host validation; never treated as evidence of guest execution."""
    expected = sign_manifest(image, 2, epoch, 0, 0, channel(recovery))
    if raw != expected or len(image) > MAX_KERNEL:
        raise ValueError("kernel manifest, signature, image or scope mismatch")
    validate_pe(image)


def compile_loader(out: Path, source: str, commit: str) -> bytes:
    config = prepare(NATIVE / "out/r03-dependencies")
    env = dict(
        os.environ,
        PHI_SOURCE_SHA256=source,
        PHI_SOURCE_COMMIT=commit,
        CARGO_TARGET_DIR=str(out),
    )
    env["RUSTFLAGS"] = (
        f"--remap-path-prefix={REPO}=/src/phikernel "
        f"--remap-path-prefix={NATIVE / 'out/r03-dependencies/vendor'}=/src/r03-dependencies "
        "--cfg phikernel_boot_loader --check-cfg=cfg(phikernel_boot_loader) "
        "-C no-redzone=yes -C link-arg=/timestamp:0 -C link-arg=/debug:none"
    )
    subprocess.run(
        [
            "cargo",
            "+" + RUST,
            "--config",
            str(config),
            "build",
            "--manifest-path",
            str(NATIVE / "boot-chain/Cargo.toml"),
            "--target",
            TARGET,
            "--release",
            "--locked",
            "--offline",
        ],
        cwd=REPO,
        env=env,
        check=True,
    )
    result = (out / TARGET / "release/phikernel-continuity-loader.efi").read_bytes()
    validate_pe(result)
    return result


def payloads(out: Path) -> dict[str, bytes]:
    return {
        "EFI/BOOT/BOOTX64.EFI": (out / "loader.efi").read_bytes(),
        "EFI/PHI/KERNEL.EFI": (out / "kernel1/BOOTX64.EFI").read_bytes(),
        "EFI/PHI/KERNEL.SIG": (out / "kernel1.sig").read_bytes(),
        "EFI/PHI/RECOVER.EFI": (out / "recovery/BOOTX64.EFI").read_bytes(),
        "EFI/PHI/RECOVER.SIG": (out / "recovery.sig").read_bytes(),
    }


def compile_bundle(out: Path, *, reproducible=True, require_clean=True) -> dict:
    out = out.resolve()
    if not out.is_relative_to(NATIVE / "out"):
        raise ValueError("build output must be inside native/out")
    out.mkdir(parents=True, exist_ok=False)
    status = run(["git", "status", "--porcelain", "--untracked-files=all"], cwd=REPO)
    if require_clean and status:
        raise ValueError("clean source commit required")
    files = source_files()
    source = hashlib.sha256(
        json.dumps(files, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    commit = run(["git", "rev-parse", "HEAD"], cwd=REPO)
    builds = {
        name: build(out / name, mode, reproducible, require_clean)
        for name, mode in PROFILES.items()
    }
    loader = compile_loader(out / "loader-target", source, commit)
    if reproducible:
        with tempfile.TemporaryDirectory(prefix="phi-loader-rebuild-") as other:
            if compile_loader(Path(other), source, commit) != loader:
                raise ValueError("independent loader builds produced different bytes")
    (out / "loader.efi").write_bytes(loader)
    write_sbom(out, RUST, TARGET, hashlib.sha256(loader).hexdigest(), r03=True)
    shutil.copytree(out / "kernel1/licenses/r03", out / "licenses/r03")
    sbom = strict_json((out / "sbom.json").read_text())
    sbom["components"][0].update(name="phikernel-continuity-loader", version="0.1.0")
    sbom["metadata"]["properties"].append(
        {
            "name": "loader_cargo_lock_sha256",
            "value": digest(NATIVE / "boot-chain/Cargo.lock"),
        }
    )
    (out / "sbom.json").write_text(json.dumps(sbom, indent=2) + "\n")
    for name in PROFILES:
        image = (out / name / "BOOTX64.EFI").read_bytes()
        epoch = 1 if name == "kernel1" else 2
        signature = sign_manifest(image, 2, epoch, 0, 0, channel(name == "recovery"))
        authenticate(signature, image, epoch, name == "recovery")
        (out / (name + ".sig")).write_bytes(signature)
    (out / "boot.img").write_bytes(make_boot_volume(payloads(out)))
    recovery_payloads = {k: v for k, v in payloads(out).items() if "KERNEL." not in k}
    (out / "recovery-boot.img").write_bytes(make_recovery_volume(recovery_payloads))
    if source_files() != files or any(
        b["source_sha256"] != source or b["commit"] != commit for b in builds.values()
    ):
        raise ValueError("source changed during bundle build")
    result = {
        "schema": "phikernel.native.boot.build.v1",
        "commit": commit,
        "source_sha256": source,
        "source_files": files,
        "dirty": bool(status),
        "kernels": builds,
        "loader_sha256": digest(out / "loader.efi"),
        "loader_sbom_sha256": digest(out / "sbom.json"),
        "boot_image_sha256": digest(out / "boot.img"),
        "recovery_boot_image_sha256": digest(out / "recovery-boot.img"),
        "signatures": {name: digest(out / (name + ".sig")) for name in PROFILES},
        "reproducible_two_builds": reproducible,
        "kernel_image_limit": MAX_KERNEL,
        "part_bytes": PART_BYTES,
        "signing_scope": "PUBLIC_DEVELOPMENT_TEST_ROOT",
        "trusted_unchanged_loader": True,
        "production_update_root_qualified": False,
        "secure_boot_qualified": False,
        "physical_hardware_qualified": False,
        "release_qualified": False,
    }
    (out / "boot-build.json").write_text(json.dumps(result, indent=2) + "\n")
    return verify_bundle(out)


def verify_bundle(out: Path) -> dict:
    result = strict_json((out / "boot-build.json").read_text())
    if (
        result.get("schema") != "phikernel.native.boot.build.v1"
        or result.get("signing_scope") != "PUBLIC_DEVELOPMENT_TEST_ROOT"
    ):
        raise ValueError("unsupported boot build or expanded key scope")
    for key in (
        "production_update_root_qualified",
        "secure_boot_qualified",
        "physical_hardware_qualified",
        "release_qualified",
    ):
        if result.get(key) is not False:
            raise ValueError("unearned boot qualification")
    if (
        digest(out / "loader.efi") != result["loader_sha256"]
        or digest(out / "boot.img") != result["boot_image_sha256"]
    ):
        raise ValueError("boot loader or volume changed")
    validate_pe((out / "loader.efi").read_bytes())
    if digest(out / "sbom.json") != result["loader_sbom_sha256"]:
        raise ValueError("loader build-input SBOM changed")
    for name, mode in PROFILES.items():
        m = verify_artifacts(out / name, boot_chain=True)
        if (
            m != result["kernels"].get(name)
            or m["mode"] != mode
            or any(
                m[k] != result[k] for k in ("commit", "source_sha256", "source_files")
            )
        ):
            raise ValueError("mixed kernel or source identity")
        sig = (out / (name + ".sig")).read_bytes()
        if digest(out / (name + ".sig")) != result["signatures"][name]:
            raise ValueError("kernel signature changed")
        authenticate(
            sig,
            (out / name / "BOOTX64.EFI").read_bytes(),
            1 if name == "kernel1" else 2,
            name == "recovery",
        )
    verify_boot_volume((out / "boot.img").read_bytes(), payloads(out))
    recovery = (out / "recovery-boot.img").read_bytes()
    if digest(out / "recovery-boot.img") != result[
        "recovery_boot_image_sha256"
    ] or recovery != make_recovery_volume(
        {k: v for k, v in payloads(out).items() if "KERNEL." not in k}
    ):
        raise ValueError("independent recovery volume changed")
    return result


def rollback_ticket(nonce: str, image: bytes, *, floor=2, usage=1) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    import struct

    if len(nonce) != 32 or floor < 2 or usage < 1:
        raise ValueError("invalid bounded kernel rollback request")
    raw = bytearray(128)
    raw[:8] = b"PHIKRB04"
    for at, value in (
        (8, floor),
        (16, usage),
        (24, 1),
        (80, 1),
        (88, usage + 1),
        (96, 4),
    ):
        struct.pack_into("<Q", raw, at, value)
    raw[32:64] = hashlib.sha256(image).digest()
    raw[64:80] = bytes.fromhex(nonce)
    return bytes(raw) + Ed25519PrivateKey.from_private_bytes(SEED).sign(
        b"PHI-KERN-RB-V4\0\0" + raw
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--development-dirty", action="store_true")
    a = p.parse_args()
    r = compile_bundle(a.out, require_clean=not a.development_dirty)
    print(
        json.dumps(
            {k: v for k, v in r.items() if k not in ("source_files", "kernels")},
            indent=2,
        )
    )
