"""Build the original no_std kernel and deterministic disposable boot volume."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

from image import make_image, validate_pe
from sbom import write_sbom
from userspace import build_userspace

NATIVE = Path(__file__).resolve().parents[1]
REPO = NATIVE.parent
TARGET = "x86_64-unknown-uefi"
RUST = "1.91.1"


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def source_files() -> dict[str, str]:
    for p in NATIVE.rglob("*"):
        if p.is_symlink() and not any(part in {"out", "target", "__pycache__", ".pytest_cache"} for part in p.relative_to(NATIVE).parts):
            raise ValueError("symlinks are not admitted as native source")
    return {
        str(p.relative_to(REPO)): sha256(p.read_bytes())
        for p in sorted(NATIVE.rglob("*"))
        if p.is_file() and not any(part in {"out", "target", "__pycache__", ".pytest_cache"}
                                    for part in p.relative_to(NATIVE).parts)
    }


def run(command, **kwargs) -> str:
    return subprocess.check_output(command, text=True, **kwargs).strip()


def compile_efi(target_dir: Path, source: str, commit: str, mode: str) -> bytes:
    user = build_userspace(NATIVE, target_dir / "user")
    env = dict(os.environ, PHI_SOURCE_SHA256=source, PHI_SOURCE_COMMIT=commit,
               PHI_BOOT_MODE=mode, CARGO_TARGET_DIR=str(target_dir),
               PHI_USER_PROGRAM=user["path"], PHI_ABI_RS=user["abi_path"])
    env["RUSTFLAGS"] = (f"--remap-path-prefix={REPO}=/src/phikernel "
                        "-C no-redzone=yes -C link-arg=/timestamp:0 -C link-arg=/debug:none")
    subprocess.run(["cargo", "+" + RUST, "build", "--locked", "--offline", "--release",
                    "--target", TARGET, "--manifest-path", str(NATIVE / "Cargo.toml")],
                   env=env, cwd=NATIVE, check=True)
    return (target_dir / TARGET / "release/phikernel-native.efi").read_bytes()


def build(out: Path, mode: str, reproducible: bool, require_clean: bool = False) -> dict:
    out = out.resolve()
    if not out.is_relative_to(NATIVE / "out"):
        raise ValueError("build output must be inside native/out")
    out.mkdir(parents=True, exist_ok=True)
    status = run(["git", "status", "--porcelain", "--untracked-files=all"], cwd=REPO)
    if require_clean and status:
        raise ValueError("clean source commit required")
    commit = run(["git", "rev-parse", "HEAD"], cwd=REPO)
    files = source_files()
    source = sha256(json.dumps(files, sort_keys=True, separators=(",", ":")).encode())
    rustc = run(["rustc", "+" + RUST, "-Vv"])
    if not rustc.startswith("rustc " + RUST + " "):
        raise ValueError("unexpected Rust toolchain")
    efi = compile_efi(out / "target", source, commit, mode)
    validate_pe(efi)
    image = make_image(efi)
    if reproducible:
        with tempfile.TemporaryDirectory(prefix="phi-native-build-") as temp:
            second = compile_efi(Path(temp), source, commit, mode)
            if second != efi or make_image(second) != image:
                raise ValueError("independent build directories produced different images")
    if source_files() != files:
        raise ValueError("source changed during build")
    (out / "BOOTX64.EFI").write_bytes(efi)
    (out / "phikernel.img").write_bytes(image)
    write_sbom(out, RUST, TARGET, sha256(efi))
    manifest = {
        "schema": "phikernel.native.build.v1", "repository": "MichaelWave369/PhiKernel",
        "commit": commit, "dirty": bool(status), "source_sha256": source, "source_files": files,
        "mode": mode, "target": TARGET, "rustc": rustc,
        "cargo": run(["cargo", "+" + RUST, "-V"]),
        "toolchain": RUST, "efi_sha256": sha256(efi), "image_sha256": sha256(image),
        "reproducible_two_builds": reproducible, "volume_payloads": ["EFI/BOOT/BOOTX64.EFI"],
        "linux_in_image": False, "release_qualified": False,
        "userspace": {k: v for k, v in build_userspace(NATIVE, out / "user").items() if k not in {"path", "abi_path"}},
    }
    (out / "build.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=NATIVE / "out/normal")
    parser.add_argument("--mode", choices=["normal", "panic", "stale-key", "unexpected-fault", "r02", "r02-permissions", "r02-shared", "r02-storage"], default="normal")
    parser.add_argument("--check-reproducible", action="store_true")
    parser.add_argument("--require-clean", action="store_true")
    args = parser.parse_args()
    result = build(args.out, args.mode, args.check_reproducible, args.require_clean)
    print(json.dumps({k: v for k, v in result.items() if k != "source_files"}, indent=2))
