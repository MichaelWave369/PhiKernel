"""Build original freestanding user code and bindings from one public ABI."""
import hashlib
from pathlib import Path
import re
import subprocess
from contracts import strict_json

def build_userspace(native: Path, destination: Path, *, display=False, input_client=False):
    destination.mkdir(parents=True, exist_ok=True)
    abi = strict_json((native / "contracts/syscall-v1.json").read_text())
    if abi["schema"] != "phikernel.native.syscall.v1":
        raise ValueError("unsupported syscall contract")
    rust, assembly = [], []
    for group, prefix, kind in (("numbers", "SYS_", "u64"), ("errors", "ERR_", "i64")):
        for name, value in abi[group].items():
            if not re.fullmatch("[A-Z_]+", name) or type(value) is not int:
                raise ValueError("invalid ABI definition")
            rust.append(f"pub const {prefix}{name}: {kind} = {value};")
            assembly.append(f".equ {prefix}{name}, {value}")
    (destination / "abi.rs").write_text("\n".join(rust) + "\n")
    (destination / "abi.inc").write_text("\n".join(assembly) + "\n")
    obj, binary = destination / "user.o", destination / "user.bin"
    subprocess.run(["as", "--64", "--fatal-warnings", "-I", str(destination), "-o", str(obj),
                    str(native / ("userspace/input.S" if input_client else "userspace/display.S" if display else "userspace/r02.S"))], check=True)
    relocations = subprocess.check_output(["objdump", "-r", str(obj)],text=True)
    if "R_X86_64_" in relocations:
        raise ValueError("reference user executable must be fully resolved")
    subprocess.run(["objcopy", "-O", "binary", "--only-section=.text", str(obj), str(binary)], check=True)
    payload = binary.read_bytes()
    if not payload or len(payload) > 4096:
        raise ValueError("user executable exceeds reference code page")
    return {
        "path": str(binary.resolve()), "abi_path": str((destination / "abi.rs").resolve()),
        "sha256": hashlib.sha256(payload).hexdigest(),
        "assembler": subprocess.check_output(["as", "--version"], text=True).splitlines()[0],
        "objcopy": subprocess.check_output(["objcopy", "--version"], text=True).splitlines()[0],
    }
