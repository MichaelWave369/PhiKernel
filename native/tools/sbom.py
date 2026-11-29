"""Build-input SBOM and preserved Rust notices; no firmware or emulator is bundled."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess


def write_sbom(out: Path, toolchain: str, target: str, image_hash: str):
    sysroot = Path(subprocess.check_output(["rustc", "+" + toolchain, "--print", "sysroot"], text=True).strip())
    libraries = sysroot / "lib/rustlib" / target / "lib"
    notice = sysroot / "share/doc/rust/COPYRIGHT-library.html"
    if not notice.is_file():
        raise ValueError("Rust standard-library redistribution notices are missing")
    (out / "licenses").mkdir(exist_ok=True)
    shutil.copyfile(notice, out / "licenses/COPYRIGHT-library.html")
    components = [{"type": "application", "name": "phikernel-native", "version": "0.1.0",
                   "hashes": [{"alg": "SHA-256", "content": image_hash}],
                   "properties": [{"name": "scope", "value": "Original native EFI executable; root project license is preserved."}]}]
    for pattern, name in (("libcore-*.rlib", "Rust core"), ("libcompiler_builtins-*.rlib", "Rust compiler builtins")):
        matches = list(libraries.glob(pattern))
        if len(matches) != 1:
            raise ValueError("ambiguous or missing toolchain library: " + pattern)
        library = matches[0]
        components.append({"type": "library", "name": name, "version": toolchain,
            "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(library.read_bytes()).hexdigest()}],
            "licenses": [{"license": {"name": "Rust distribution terms, including exceptions; see licenses/COPYRIGHT-library.html"}}],
            "properties": [{"name": "distribution_file", "value": library.name},
                           {"name": "scope", "value": "Toolchain linkage input; symbol-level minimization not asserted."}]})
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
           "metadata": {"lifecycles": [{"phase": "build"}],
                        "properties": [{"name": "external_cargo_dependencies", "value": "0"},
                                       {"name": "redistribution_qualification", "value": "Research candidate; firmware/emulator not bundled; final release license audit required."}]},
           "components": components}
    (out / "sbom.json").write_text(json.dumps(bom, indent=2) + "\n")
