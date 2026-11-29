"""Prepare checksum-pinned upstream archives for an entirely offline R0.3 build.

Original archive bytes/notices stay in source; extraction and generated Cargo
checksums live only under native/out. No package installer, network or host write.
"""

import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import tarfile
import tomllib

NATIVE = Path(__file__).resolve().parents[1]


def prepare(destination: Path) -> Path:
    destination = destination.resolve()
    if not destination.is_relative_to(NATIVE / "out"):
        raise ValueError("dependency build directory must stay under native/out")
    manifest = json.loads((NATIVE / "r03/dependencies.json").read_text())
    lock = tomllib.loads((NATIVE / "r03/Cargo.lock").read_text())
    locked = {
        (p["name"], p["version"]): p["checksum"]
        for p in lock["package"]
        if "checksum" in p
    }
    if len(manifest["packages"]) != len(locked):
        raise ValueError("dependency inventory differs from locked graph")
    destination.mkdir(parents=True, exist_ok=True)
    vendor = destination / "vendor"
    if vendor.exists():
        shutil.rmtree(vendor)
    vendor.mkdir()
    for package in manifest["packages"]:
        name, version = package["name"], package["version"]
        if not re.fullmatch(r"[a-zA-Z0-9_.-]+", name) or not re.fullmatch(
            r"[a-zA-Z0-9_.+-]+", version
        ):
            raise ValueError("invalid dependency identity")
        archive = NATIVE / "r03" / package["archive"]
        expected = locked[(name, version)]
        if (
            hashlib.sha256(archive.read_bytes()).hexdigest() != expected
            or package["sha256"] != expected
        ):
            raise ValueError("upstream archive checksum mismatch")
        target = vendor / (name + "-" + version)
        target.mkdir()
        files, size = {}, 0
        with tarfile.open(archive, "r:gz") as source:
            for member in source:
                path = PurePosixPath(member.name)
                if (
                    path.is_absolute()
                    or ".." in path.parts
                    or not path.parts
                    or path.parts[0] != name + "-" + version
                ):
                    raise ValueError("unsafe archive member")
                if member.isdir():
                    continue
                if (
                    not member.isfile()
                    or len(files) >= 10000
                    or member.size > 16 * 1024 * 1024
                ):
                    raise ValueError("unsupported archive member")
                size += member.size
                if size > 64 * 1024 * 1024:
                    raise ValueError("archive extraction bound")
                relative = Path(*path.parts[1:])
                key = relative.as_posix()
                if key in files or key == ".cargo-checksum.json":
                    raise ValueError("ambiguous archive member")
                data = source.extractfile(member).read()
                if len(data) != member.size:
                    raise ValueError("truncated dependency archive")
                output = target / relative
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_bytes(data)
                files[key] = hashlib.sha256(data).hexdigest()
        (target / ".cargo-checksum.json").write_text(
            json.dumps({"files": files, "package": expected})
        )
    config = destination / "cargo-source.toml"
    config.write_text(
        '[source.crates-io]\nreplace-with="r03-vendored"\n[source.r03-vendored]\ndirectory='
        + json.dumps(str(vendor))
        + "\n"
    )
    return config


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    print(prepare(parser.parse_args().out))
