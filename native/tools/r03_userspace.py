"""Build original freestanding ELF services and deterministic development manifests."""

import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

from r03_deps import NATIVE, prepare

SEED = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")


def sign_manifest(
    image: bytes,
    kind: int,
    epoch: int,
    rights: int,
    uid: int,
    identity: bytes | None = None,
) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    private = Ed25519PrivateKey.from_private_bytes(SEED)
    public = private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    value = bytearray(128)
    value[:8] = b"PHIIM003"
    struct.pack_into("<IIQQ", value, 8, 3, kind, epoch, len(image))
    value[32:64] = hashlib.sha256(image).digest()
    struct.pack_into("<QI", value, 64, rights, uid)
    value[80:112] = (
        identity
        if identity is not None
        else hashlib.sha256(b"PhiKernel explicit development manifest" + image).digest()
    )
    value[112:128] = hashlib.sha256(public).digest()[:16]
    return bytes(value) + private.sign(b"PHI-IMAGE-V3\0\0\0\0" + value)


def build_services(destination: Path, config: Path, *, network: bool = False,
                   secondary: bool = False, dual_service: bool = False) -> dict:
    if network and secondary:
        raise ValueError("secondary staging requires the block-primary profile")
    destination = destination.resolve()
    destination.mkdir(parents=True, exist_ok=True)
    repository = NATIVE.parent
    env = dict(os.environ, CARGO_TARGET_DIR=str(destination / "cargo"))
    env["RUSTFLAGS"] = (
        f"--remap-path-prefix={repository}=/src/phikernel "
        f"--remap-path-prefix={NATIVE / 'out/r03-dependencies/vendor'}=/src/r03-dependencies "
        "-C no-redzone=yes -C relocation-model=static -C code-model=kernel "
        f"-C link-arg=-T{NATIVE / 'r03/user/link.ld'} -C link-arg=--build-id=none"
    )
    command = [
        "cargo",
        "+1.91.1",
        "--config",
        str(config),
        "build",
        "--manifest-path",
        str(NATIVE / "r03/user/Cargo.toml"),
        "--target",
        "x86_64-unknown-none",
        "--locked",
        "--offline",
        "--release",
    ]
    subprocess.run(
        command + ["--bin", "phi3-application1", "--bin", "phi3-application2"],
        env=env,
        cwd=NATIVE,
        check=True,
    )
    for version in (1, 2):
        image = (
            destination
            / "cargo/x86_64-unknown-none/release"
            / f"phi3-application{version}"
        ).read_bytes()
        path = destination / f"application{version}.elf"
        path.write_bytes(image)
        manifest = destination / f"application{version}.manifest"
        manifest.write_bytes(
            sign_manifest(
                image,
                1,
                version,
                16,
                1001,
                hashlib.sha256(b"PhiKernel R0.3 application channel").digest(),
            )
        )
        env[f"PHI3_APPLICATION{version}"] = str(path)
        env[f"PHI3_APPLICATION{version}_MANIFEST"] = str(manifest)
    subprocess.run(command + ["--bins"], env=env, cwd=NATIVE, check=True)
    roles = [
        ("driver", 3, 15, 0),
        ("storage", 1, 56, 0),
        ("client", 1, 560, 1001),
        ("probe", 1, 16, 1002),
        ("compute", 1, 16, 1003),
        ("hardwareprobe", 1, 16, 1004),
        ("installer", 1, 1072, 0),
        ("application1", 1, 16, 1001),
        ("application2", 1, 16, 1001),
    ]
    if network:
        grants = {
            "driver": 71,
            "storage": 2112,
            "client": 64,
            "probe": 0,
            "compute": 0,
            "hardwareprobe": 0,
        }
        roles = [
            (role, kind, grants.get(role, rights), uid)
            for role, kind, rights, uid in roles
        ]
    if secondary:
        roles.append(("secondarydriver", 3, 71, 0))
    if dual_service:
        if not secondary or network:
            raise ValueError("dual service requires secondary block-primary profile")
        roles = [(role, kind, rights | (64 if role == "client" else 0), uid) for role,kind,rights,uid in roles]
        roles.append(("secondaryservice", 1, 2112, 0))
    result = {}
    for role, kind, rights, uid in roles:
        binary = (
            destination
            / "cargo/x86_64-unknown-none/release"
            / ("phi3-probe" if role in ("compute", "hardwareprobe") else "phi3-" + role)
        )
        if role == "secondarydriver":
            binary = destination / "cargo/x86_64-unknown-none/release/phi3-netdriver"
        if role == "secondaryservice":
            binary = destination / "cargo/x86_64-unknown-none/release/phi3-netservice"
        if network and role in ("driver", "storage", "client", "probe"):
            name = {
                "driver": "netdriver",
                "storage": "netservice",
                "client": "netclient",
                "probe": "netprobe",
            }[role]
            binary = (
                destination / "cargo/x86_64-unknown-none/release" / ("phi3-" + name)
            )
        image = binary.read_bytes()
        if not image.startswith(b"\x7fELF") or len(image) > 2 * 1024 * 1024:
            raise ValueError("invalid native user executable")
        path = destination / (role + ".elf")
        path.write_bytes(image)
        identity = None
        if role == "driver":
            identity = (b"PHINET04" if network else b"PHIDRV03") + struct.pack(
                "<HHHHQIHBB", 40, 65, 32, 4, 0x10000000, 131072, 3, 1, 0
            )
        elif role == "secondarydriver":
            identity = b"PHINET05" + struct.pack(
                "<HHHHQIHBB", 48, 66, 32, 4, 0x10000000, 131072, 3, 1, 0
            )
        elif role.startswith("application"):
            identity = hashlib.sha256(b"PhiKernel R0.3 application channel").digest()
        manifest = destination / (role + ".manifest")
        manifest.write_bytes(
            sign_manifest(
                image,
                kind,
                int(role[-1]) if role.startswith("application") else 1,
                rights,
                uid,
                identity,
            )
        )
        result[role] = {
            "path": str(path),
            "manifest": str(manifest),
            "image_sha256": hashlib.sha256(image).hexdigest(),
            "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
            "bytes": len(image),
            "rights": rights,
            "uid": uid,
            "key_scope": "PUBLIC_DEVELOPMENT_TEST_ROOT",
        }
    (destination / "driver-capabilities.json").write_text(
        json.dumps(
            {
                "schema": "phikernel.native.driver-warrant.v1",
                "signed_manifest_sha256": result["driver"]["manifest_sha256"],
                "image_sha256": result["driver"]["image_sha256"],
                "pci_bdf": 40,
                "vendor": 6900,
                "device_id": 4161 if network else 4162,
                "mmio_pages": 4,
                "dma_pages": 32,
                "iova": 0x10000000,
                "dma_bytes": 131072,
                "interrupt_vector": 65,
                "iommu_required": True,
                "interrupt_remapping_required": True,
                "restart_budget": 1,
                "scope": "REFERENCE_NETWORK_PROFILE_ONLY"
                if network
                else "REFERENCE_PROFILE_ONLY",
                "key_scope": "PUBLIC_DEVELOPMENT_TEST_ROOT",
            },
            indent=2,
        )
        + "\n"
    )
    (destination / "services.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    config = prepare(NATIVE / "out/r03-dependencies")
    print(json.dumps(build_services(args.out, config), indent=2))
