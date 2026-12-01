"""Execute a fresh, disk-read-only, networkless QEMU VM and preserve raw evidence.

Evidence assumes an honest host/runner/compiler. Hashes and the fresh challenge
detect stale or mismatched artifacts; they do not authenticate a hostile producer.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import time

from image import extract_efi, validate_pe
from contracts import strict_json


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_artifacts(build_dir: Path, *, boot_chain: bool = False) -> dict:
    manifest = strict_json((build_dir / "build.json").read_text())
    if type(manifest) is not dict:
        raise ValueError("invalid build manifest")
    if manifest.get("schema") != "phikernel.native.build.v1":
        raise ValueError("unsupported build manifest")
    modes = {"r04-pointer", "r04-input-client", "r04-keyboard-irq", "r04-keyboard", "r04-display-service", "r04-framebuffer", "normal", "panic", "stale-key", "unexpected-fault", "r02", "r02-permissions", "r02-shared", "r02-storage", "r03", "r03-recovery", "r03-network", "r03-dual-discovery", "r03-dual-grant", "r03-dual-execute", "r03-dual-exchange", "r03-dual-service", "r03-dual-nic-retire", "r03-dual-nic-dma-retire", "r03-dual-nic-restart", "r03-dual-nic-dma-restart"}
    if boot_chain:
        modes = {"r03-kernel-v1", "r03-kernel-v2", "r03-boot-recovery"}
    if manifest.get("mode") not in modes:
        raise ValueError("unsupported boot mode")
    files = manifest.get("source_files")
    if not isinstance(files, dict) or not files:
        raise ValueError("missing source hash inventory")
    for name, value in files.items():
        if not name.startswith("native/") or ".." in Path(name).parts or type(value) is not str or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
            raise ValueError("invalid source hash inventory")
    source = hashlib.sha256(json.dumps(files, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if source != manifest.get("source_sha256"):
        raise ValueError("source inventory hash mismatch")
    for field, length in [("commit", 40), ("source_sha256", 64), ("efi_sha256", 64), ("image_sha256", 64)]:
        value = manifest.get(field)
        if not isinstance(value, str) or len(value) != length or any(c not in "0123456789abcdef" for c in value):
            raise ValueError("missing or malformed " + field)
    if manifest.get("linux_in_image") is not False or manifest.get("release_qualified") is not False:
        raise ValueError("invalid substrate or release claim")
    if manifest.get("volume_payloads") != ["EFI/BOOT/BOOTX64.EFI"]:
        raise ValueError("unexpected volume payload declaration")
    if digest(build_dir / "BOOTX64.EFI") != manifest["efi_sha256"] or digest(build_dir / "phikernel.img") != manifest["image_sha256"]:
        raise ValueError("build artifact hash mismatch")
    efi = extract_efi((build_dir / "phikernel.img").read_bytes())
    if efi != (build_dir / "BOOTX64.EFI").read_bytes():
        raise ValueError("volume executable mismatch")
    validate_pe(efi)
    return manifest


def verify_transcript(raw: str, manifest: dict, nonce: str, returncode: int, timed_out: bool, storage_case=None) -> list[dict]:
    if manifest.get("mode") == "r04-input-client":
        from input_verify import verify
        return verify(raw,manifest,nonce,returncode,timed_out)
    if manifest.get("mode") == "r04-display-service":
        from display_verify import verify
        return verify(raw,manifest,nonce,returncode,timed_out)
    if manifest.get("mode") in {"r02", "r02-permissions", "r02-shared", "r02-storage"}:
        from r02_verify import verify
        return verify(raw,manifest,nonce,returncode,timed_out,storage_case)
    if timed_out:
        raise ValueError("QEMU timed out; no boot acceptance")
    if len(raw) > 1_000_000:
        raise ValueError("serial evidence exceeds bound")
    fields = {
        "boot": {"source_sha256", "commit", "mode", "nonce"},
        "memory_map": {"descriptors", "descriptor_size", "descriptor_version", "conventional_pages", "attempt"},
        "stale_map_key": {"attempt"}, "exit_boot_services": {"attempt", "status"},
        "kernel_entry": {"firmware_services_available", "linux_present"},
        "cpu": {"long_mode", "nx", "apic"}, "panic": {"code"},
        "unexpected_page_fault": {"address", "error", "rip"},
        "page_fault": {"kind", "address", "error", "recovered"},
        "paging_probe": {"own_cr3", "distinct_translations", "image_w_xor_x", "guard_denied",
                         "write_denied", "execute_denied", "null_denied", "cpl", "user_isolation"},
        "timer_probe": {"source", "ticks", "idt_owned", "preemptive_scheduler"},
        "frame_probe": {"pages", "readback", "zero_on_release", "ownership_denied", "double_free_denied",
                        "stale_handle_denied", "quota_denied", "exhaustion_contained", "process_isolation"},
        "pointer_ready": {"base","width","height","stride","bytes","pixel_format","readback","owned_cr3","firmware_services_available","x","y","down","clicks","tick","device_id","polling"},
        "pointer_event": {"index","flags","raw_x","raw_y","dx","dy","x","y","down","clicks","tick","readback"},
        "pointer_complete": {"count","elapsed_ticks","controller_disabled","clicks"},
        "keyboard_irq_route": {"gsi","vector","destination","pins","edge","active_high","pic_masked"},
        "keyboard_irq_byte": {"index","vector","scan","status","isr","eoi_clear"},
        "keyboard_irq_retired": {"vector","received","consumed","masked","pending","in_service","controller_irq_disabled"},
        "keyboard_ready": {"base", "width", "height", "stride", "bytes", "pixel_format", "readback", "owned_cr3", "firmware_services_available", "translated_set", "polling", "tick"},
        "keyboard_event": {"index", "make", "break", "digit", "tick"},
        "keyboard_complete": {"count", "elapsed_ticks", "controller_disabled"},
        "framebuffer_ready": {"base", "width", "height", "stride", "bytes", "pixel_format", "readback", "owned_cr3", "firmware_services_available"},
        "ready": {"phase", "user_processes", "hardware_qualified", "release_qualified"},
    }
    events = []
    for line in raw.splitlines():
        if line.startswith("PHI "):
            event = strict_json(line[4:])
            if type(event) is not dict or type(event.get("schema")) is not int or event.get("schema") != 1 or type(event.get("seq")) is not int or event.get("seq") != len(events):
                raise ValueError("invalid event schema or sequence")
            if type(event.get("event")) is not str or event["event"] not in fields or set(event) != fields[event["event"]] | {"schema", "seq", "event"}:
                raise ValueError("unexpected event fields or simulated evidence")
            integers = {"schema", "seq", "descriptors", "descriptor_size", "descriptor_version", "conventional_pages",
                        "attempt", "status", "address", "error", "rip", "pages", "cpl", "ticks", "base", "width", "height", "stride", "bytes", "pixel_format", "translated_set", "tick", "index", "make", "break", "digit", "count", "elapsed_ticks", "gsi", "vector", "destination", "pins", "scan", "received", "consumed", "x", "y", "clicks", "device_id", "flags", "raw_x", "raw_y", "dx", "dy"}
            strings = {"event", "source_sha256", "commit", "mode", "nonce", "kind", "source", "phase", "code"}
            for key, value in event.items():
                required = int if key in integers else str if key in strings else bool
                if type(value) is not required:
                    raise ValueError("wrong event value type")
            events.append(event)
    if not events or events[0].get("event") != "boot":
        raise ValueError("missing actual kernel boot evidence")
    first = events[0]
    for key, expected in [("source_sha256", manifest["source_sha256"]), ("commit", manifest["commit"]),
                          ("mode", manifest["mode"]), ("nonce", nonce)]:
        if first.get(key) != expected:
            raise ValueError("wrong boot identity: " + key)
    names = [e.get("event") for e in events]
    mode = manifest["mode"]
    expected = ["boot", "memory_map"]
    if mode == "stale-key":
        expected += ["stale_map_key", "memory_map"]
    expected += ["exit_boot_services", "kernel_entry", "cpu"]
    if mode == "panic":
        expected += ["panic"]
    elif mode == "unexpected-fault":
        expected += ["frame_probe", "unexpected_page_fault", "panic"]
    else:
        expected += ["frame_probe"] + ["page_fault"] * 4 + ["paging_probe", "timer_probe", "ready"]
    if mode == "r04-framebuffer":
        expected[-1] = "framebuffer_ready"
    if mode == "r04-keyboard":
        expected[-1:] = ["keyboard_ready"] + ["keyboard_event"]*6 + ["keyboard_complete","framebuffer_ready"]
    if mode == "r04-keyboard-irq":
        expected[-1:] = ["keyboard_irq_route","keyboard_ready"] + ["keyboard_irq_byte","keyboard_irq_byte","keyboard_event"]*6 + ["keyboard_irq_retired","keyboard_complete","framebuffer_ready"]
    if mode == "r04-pointer":
        expected[-1:] = ["pointer_ready"] + ["pointer_event"]*5 + ["pointer_complete","framebuffer_ready"]
    if names != expected:
        raise ValueError("unexpected boot sequence: " + repr(names))
    if returncode != (0 if mode in {"r04-framebuffer","r04-keyboard","r04-keyboard-irq","r04-pointer"} else 35 if mode in {"panic", "unexpected-fault"} else 33):
        raise ValueError("unexpected VM termination")
    handoff = next(e for e in events if e["event"] == "exit_boot_services")
    if handoff.get("status") != 0 or handoff.get("attempt") != (1 if mode == "stale-key" else 0):
        raise ValueError("incorrect firmware handoff")
    maps = [e for e in events if e["event"] == "memory_map"]
    for i, memory_map in enumerate(maps):
        if memory_map.get("attempt") != i or type(memory_map.get("descriptors")) is not int or memory_map["descriptors"] <= 0:
            raise ValueError("missing memory map")
        if type(memory_map.get("descriptor_size")) is not int or memory_map["descriptor_size"] < 40 or memory_map.get("descriptor_version") != 1:
            raise ValueError("invalid descriptor layout")
        if type(memory_map.get("conventional_pages")) is not int or memory_map["conventional_pages"] < 16:
            raise ValueError("missing conventional RAM")
    entry = next(e for e in events if e["event"] == "kernel_entry")
    if entry.get("firmware_services_available") is not False or entry.get("linux_present") is not False:
        raise ValueError("invalid native handoff claim")
    cpu = next(e for e in events if e["event"] == "cpu")
    if cpu.get("long_mode") is not True or type(cpu.get("nx")) is not bool or type(cpu.get("apic")) is not bool:
        raise ValueError("missing CPU evidence")
    if mode in {"panic", "unexpected-fault"}:
        if events[-1].get("code") != ("RUST_PANIC" if mode == "panic" else "UNEXPECTED_PAGE_FAULT"):
            raise ValueError("wrong panic path")
        if mode == "unexpected-fault":
            fault = events[-2]
            if fault.get("address") != 0x40001000 or fault.get("error") != 0:
                raise ValueError("wrong unexpected fault")
    if mode != "panic":
        probe = next(e for e in events if e["event"] == "frame_probe")
        if probe.get("pages") != 16 or probe.get("process_isolation") is not False:
            raise ValueError("invalid allocator scope")
        for field in ("readback", "zero_on_release", "ownership_denied", "double_free_denied",
                      "stale_handle_denied", "quota_denied", "exhaustion_contained"):
            if probe.get(field) is not True:
                raise ValueError("failed allocator probe: " + field)
    if mode in {"normal", "stale-key", "r04-framebuffer", "r04-keyboard", "r04-keyboard-irq", "r04-pointer"}:
        faults = [e for e in events if e["event"] == "page_fault"]
        for event, (kind, address, error) in zip(faults, [
            ("guard", 0x40001000, 0), ("write_protect", 0x40002000, 3),
            ("no_execute", 0x40003010, 17), ("guard", 0, 0),
        ]):
            if (event.get("kind"), event.get("address"), event.get("error")) != (kind, address, error) or event.get("recovered") is not True:
                raise ValueError("wrong CPU page fault evidence")
        paging = next(e for e in events if e["event"] == "paging_probe")
        for field in ("own_cr3", "distinct_translations", "image_w_xor_x", "guard_denied", "write_denied", "execute_denied", "null_denied"):
            if paging.get(field) is not True:
                raise ValueError("failed paging probe: " + field)
        if paging.get("cpl") != 0 or paging.get("user_isolation") is not False:
            raise ValueError("unsupported user isolation claim")
        timer = next(e for e in events if e["event"] == "timer_probe")
        if timer.get("source") != "xAPIC" or timer.get("ticks") != 8 or timer.get("idt_owned") is not True or timer.get("preemptive_scheduler") is not False:
            raise ValueError("invalid timer or scheduler claim")
        ready = events[-1]
        if mode in {"r04-framebuffer","r04-keyboard","r04-keyboard-irq","r04-pointer"}:
            from framebuffer_suite import validate_layout
            validate_layout(ready)
            if mode == "r04-keyboard":
                from keyboard_verify import verify_keyboard
                verify_keyboard(events[-9:])
            elif mode == "r04-keyboard-irq":
                from keyboard_verify import verify_keyboard_irq
                verify_keyboard_irq(events[-23:])
            elif mode == "r04-pointer":
                from pointer_verify import verify_pointer
                verify_pointer(events[-8:])
        elif ready.get("phase") != "GENESIS" or any(ready.get(k) is not False for k in
                ("user_processes", "hardware_qualified", "release_qualified")):
            raise ValueError("unsupported readiness promotion")
    return events


def execute(build_dir: Path, evidence: Path, qemu: str, code: Path, variables: Path,
            timeout: int = 30, storage: Path | None = None, storage_case: str | None = None) -> dict:
    build_dir, evidence = build_dir.resolve(), evidence.resolve()
    manifest = verify_artifacts(build_dir)
    if manifest["mode"] in {"r04-framebuffer", "r04-display-service", "r04-keyboard", "r04-keyboard-irq", "r04-input-client", "r04-pointer"}:
        raise ValueError("framebuffer requires independent QMP screen witness")
    storage_before = None
    if manifest["mode"] == "r02-storage":
        if storage is None or storage_case not in {"format", "append", "prepare", "recover", "corrupt"}:
            raise ValueError("explicit disposable storage and scenario required")
        if storage.is_symlink() or not storage.resolve().is_relative_to(Path(__file__).resolve().parents[1] / "out") or not storage.is_file() or storage.stat().st_size != 32768:
            raise ValueError("storage must be a disposable 32-KiB regular file under native/out")
        storage = storage.resolve()
        storage_before = digest(storage)
    elif storage is not None or storage_case is not None:
        raise ValueError("storage attachment requires the explicit storage profile")
    if evidence.exists():
        raise ValueError("evidence directory must be new; preserved runs are immutable")
    evidence.mkdir(parents=True)
    shutil.copyfile(variables, evidence / "OVMF_VARS.fd")
    nonce = secrets.token_hex(16)
    binary = Path(shutil.which(qemu) or qemu).resolve()
    version = subprocess.check_output([str(binary), "--version"], text=True).strip()
    command = [str(binary), "-machine", "pc-q35-8.2,accel=tcg", "-cpu", "qemu64", "-smp", "1",
               "-m", "128M", "-nodefaults", "-display", "none", "-monitor", "none", "-nic", "none",
               "-no-reboot", "-rtc", "base=2026-01-01T00:00:00,clock=vm",
               "-icount", "shift=0,align=off,sleep=off",
               "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={code.resolve()}",
               "-drive", f"if=pflash,format=raw,unit=1,file={evidence / 'OVMF_VARS.fd'}",
               "-drive", f"if=none,id=boot,format=raw,readonly=on,file={build_dir / 'phikernel.img'}",
               "-device", "virtio-blk-pci,drive=boot", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
               "-fw_cfg", f"name=opt/phikernel/nonce,string={nonce}",
               "-serial", f"file:{evidence / 'serial.log'}"]
    if storage is not None:
        command += ["-drive", f"if=none,id=continuity,format=raw,cache=writeback,file={storage}",
                    "-device", "virtio-blk-pci,drive=continuity,disable-modern=on,addr=0x5,num-queues=1"]
    data_dir = Path(os.environ.get("QEMU_DATA_DIR", "/usr/share/qemu"))
    if data_dir.is_dir():
        command += ["-L", str(data_dir.resolve())]
    start = time.monotonic()
    timed_out = False
    try:
        completed = subprocess.run(command, capture_output=True, timeout=timeout)
        returncode, stdout, stderr = completed.returncode, completed.stdout, completed.stderr
    except subprocess.TimeoutExpired as exc:
        returncode, stdout, stderr, timed_out = -1, exc.stdout or b"", exc.stderr or b"", True
    (evidence / "qemu.stdout").write_bytes(stdout)
    (evidence / "qemu.stderr").write_bytes(stderr)
    serial = evidence / "serial.log"
    if not serial.exists():
        serial.write_bytes(b"")
    record = {
        "schema": "phikernel.native.execution.v1", "kind": "QEMU_TCG_EXECUTION",
        "status": "FAIL", "build": manifest, "nonce": nonce, "command": command,
        "qemu_version": version, "qemu_sha256": digest(binary),
        "qemu_data_files": {str(p.name): digest(p) for p in sorted(data_dir.glob("*")) if p.is_file()},
        "firmware_code_sha256": digest(code), "firmware_vars_template_sha256": digest(variables),
        "serial_sha256": digest(serial), "returncode": returncode, "timed_out": timed_out,
        "elapsed_seconds": round(time.monotonic() - start, 3),
        "hardware_qualified": False, "release_qualified": False, "authority": "NONE",
    }
    if storage is not None:
        record["storage"] = {"case": storage_case, "path": str(storage), "bytes": 32768,
                             "before_sha256": storage_before, "after_sha256": digest(storage)}
    try:
        record["events"] = verify_transcript(serial.read_text(errors="replace"), manifest, nonce, returncode, timed_out, storage_case)
        # Detect accidental artifact modification while the VM was executing.
        verify_artifacts(build_dir)
        record["status"] = "PASS"
    except (ValueError, KeyError, TypeError) as exc:
        record["failure"] = str(exc)
    (evidence / "execution.json").write_text(json.dumps(record, indent=2) + "\n")
    if record["status"] != "PASS":
        raise ValueError(record["failure"] + "; see " + str(evidence))
    return record


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", required=True, type=Path)
    parser.add_argument("--evidence", required=True, type=Path)
    parser.add_argument("--qemu", default=os.environ.get("QEMU", "qemu-system-x86_64"))
    parser.add_argument("--ovmf-code", required=True, type=Path)
    parser.add_argument("--ovmf-vars", required=True, type=Path)
    parser.add_argument("--timeout", type=int, choices=range(5, 61), default=30)
    parser.add_argument("--storage", type=Path)
    parser.add_argument("--storage-case", choices=("format", "append", "prepare", "recover", "corrupt"))
    args = parser.parse_args()
    result = execute(args.build, args.evidence, args.qemu, args.ovmf_code, args.ovmf_vars, args.timeout, args.storage, args.storage_case)
    print(json.dumps({k: result[k] for k in ("status", "kind", "returncode", "serial_sha256", "firmware_code_sha256")}, indent=2))
