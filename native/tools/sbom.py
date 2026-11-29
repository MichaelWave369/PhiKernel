"""Build-input SBOM and preserved Rust notices; no firmware or emulator is bundled."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess


def write_sbom(out: Path, toolchain: str, target: str, image_hash: str, r03: bool = False):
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
    if r03:
        packages=json.loads((Path(__file__).resolve().parents[1]/"r03/dependencies.json").read_text())["packages"]
        bom["components"][0].update(name="phikernel-native-r03",version="0.3.0")
        bom["metadata"]["properties"][0]["value"]=str(len(packages))
        for p in packages:
            bom["components"].append({"type":"library","name":p["name"],"version":p["version"],"purl":f"pkg:cargo/{p['name']}@{p['version']}","hashes":[{"alg":"SHA-256","content":p["sha256"]}],"licenses":[{"expression":p["license"]}],"properties":[{"name":"scope","value":"Pinned build graph input; not all target/host dependencies are linked"},{"name":"preserved_notices","value":",".join("licenses/r03/"+v.removeprefix("notices/") for v in p["notices"])}]})
        user_libraries=sysroot/"lib/rustlib/x86_64-unknown-none/lib"
        for pattern in ("libcore-*.rlib","libcompiler_builtins-*.rlib"):
            matches=list(user_libraries.glob(pattern))
            if len(matches)!=1:raise ValueError("missing user-space toolchain linkage input")
            p=matches[0]
            bom["components"].append({"type":"library","name":"Rust freestanding user-space "+p.name.split("-")[0],"version":toolchain,"hashes":[{"alg":"SHA-256","content":hashlib.sha256(p.read_bytes()).hexdigest()}],"properties":[{"name":"target","value":"x86_64-unknown-none"}],"licenses":[{"license":{"name":"Rust distribution terms; licenses/COPYRIGHT-library.html"}}]})
    (out / "sbom.json").write_text(json.dumps(bom, indent=2) + "\n")
