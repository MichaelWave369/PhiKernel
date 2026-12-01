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
    user = build_userspace(NATIVE, target_dir / "user", display=mode == "r04-display-service",input_client=mode=="r04-input-client")
    env = dict(os.environ, PHI_SOURCE_SHA256=source, PHI_SOURCE_COMMIT=commit,
               PHI_BOOT_MODE=mode, CARGO_TARGET_DIR=str(target_dir),
               PHI_USER_PROGRAM=user["path"], PHI_ABI_RS=user["abi_path"])
    env["RUSTFLAGS"] = (f"--remap-path-prefix={REPO}=/src/phikernel "
                        "--check-cfg=cfg(phikernel_r03) --check-cfg=cfg(phikernel_boot_loader) --check-cfg=cfg(phikernel_secondary_stage) --check-cfg=cfg(phikernel_dual_service) -C no-redzone=yes -C link-arg=/timestamp:0 -C link-arg=/debug:none")
    manifest=NATIVE/"Cargo.toml"
    arguments=[]
    binary="phikernel-native"
    if mode.startswith("r03"):
        from r03_deps import prepare
        from r03_userspace import build_services
        config=prepare(NATIVE/"out/r03-dependencies")
        secondary = mode in ("r03-dual-discovery", "r03-dual-grant", "r03-dual-execute", "r03-dual-exchange", "r03-dual-service", "r03-dual-nic-retire", "r03-dual-nic-dma-retire", "r03-dual-nic-restart", "r03-dual-nic-dma-restart")
        services=build_services(target_dir/"services",config,network=mode=="r03-network",secondary=secondary,dual_service=mode in ("r03-dual-service", "r03-dual-nic-retire", "r03-dual-nic-dma-retire", "r03-dual-nic-restart", "r03-dual-nic-dma-restart"))
        if mode in ("r03-dual-service", "r03-dual-nic-retire", "r03-dual-nic-dma-retire", "r03-dual-nic-restart", "r03-dual-nic-dma-restart"):
            env["RUSTFLAGS"] += " --cfg phikernel_dual_service"
        if secondary:
            env["RUSTFLAGS"] += " --cfg phikernel_secondary_stage"
        for role,record in services.items():
            env["PHI3_"+role.upper()]=record["path"]
            env["PHI3_"+role.upper()+"_MANIFEST"]=record["manifest"]
        manifest=NATIVE/"r03/Cargo.toml"
        arguments=["--config",str(config)]
        binary="phikernel-native-r03"
        env["RUSTFLAGS"] += " --cfg phikernel_r03 "+f"--remap-path-prefix={NATIVE/'out/r03-dependencies/vendor'}=/src/r03-dependencies"
    subprocess.run(["cargo", "+" + RUST, *arguments,"build", "--locked", "--offline", "--release",
                    "--target", TARGET, "--manifest-path", str(manifest)],
                   env=env, cwd=NATIVE, check=True)
    return (target_dir / TARGET / "release"/(binary+".efi")).read_bytes()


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
    write_sbom(out, RUST, TARGET, sha256(efi),r03=mode.startswith("r03"))
    manifest = {
        "schema": "phikernel.native.build.v1", "repository": "MichaelWave369/PhiKernel",
        "commit": commit, "dirty": bool(status), "source_sha256": source, "source_files": files,
        "mode": mode, "target": TARGET, "rustc": rustc,
        "cargo": run(["cargo", "+" + RUST, "-V"]),
        "toolchain": RUST, "efi_sha256": sha256(efi), "image_sha256": sha256(image),
        "reproducible_two_builds": reproducible, "volume_payloads": ["EFI/BOOT/BOOTX64.EFI"],
        "linux_in_image": False, "release_qualified": False,
        "userspace": {k: v for k, v in build_userspace(NATIVE, out / "user",input_client=mode=="r04-input-client").items() if k not in {"path", "abi_path"}},
    }
    if mode.startswith("r03"):
        import shutil
        services=json.loads((out/"target/services/services.json").read_text())
        manifest["native_services"]={role:{k:v for k,v in data.items() if k not in {"path","manifest"}} for role,data in services.items()}
        shutil.copytree(out/"target/services",out/"services",ignore=shutil.ignore_patterns("cargo"),dirs_exist_ok=True)
        manifest["user_target"]="x86_64-unknown-none"
        manifest["development_signing_root"]=True
        manifest["r03_dependencies_sha256"]=sha256((NATIVE/"r03/dependencies.json").read_bytes())
        shutil.copytree(NATIVE/"r03/notices",out/"licenses/r03",dirs_exist_ok=True)
    (out / "build.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=NATIVE / "out/normal")
    parser.add_argument("--mode", choices=["r04-pointer", "r04-input-client", "r04-keyboard-irq", "r04-keyboard", "r04-display-service", "r04-framebuffer", "normal", "panic", "stale-key", "unexpected-fault", "r02", "r02-permissions", "r02-shared", "r02-storage", "r03", "r03-recovery", "r03-network", "r03-dual-discovery", "r03-dual-grant", "r03-dual-execute", "r03-dual-exchange", "r03-dual-service", "r03-dual-nic-retire", "r03-dual-nic-dma-retire", "r03-dual-nic-restart", "r03-dual-nic-dma-restart"], default="normal")
    parser.add_argument("--check-reproducible", action="store_true")
    parser.add_argument("--require-clean", action="store_true")
    args = parser.parse_args()
    result = build(args.out, args.mode, args.check_reproducible, args.require_clean)
    print(json.dumps({k: v for k, v in result.items() if k != "source_files"}, indent=2))
