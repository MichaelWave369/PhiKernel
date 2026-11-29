"""Real R0.2 CPU/process and restart-persistence acceptance; retains raw logs.

Storage is a newly created, explicitly attached 32-KiB file under native/out.
The production machine's disks are never attached. Tamper tests are host parser
tests derived from real captures and are never counted as VM runs.
"""
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path

from build import NATIVE, build
from contracts import strict_json
from run import digest, execute, verify_transcript


def snapshot(disk: Path, destination: Path):
    raw = disk.read_bytes()
    if len(raw) != 32768:
        raise ValueError("invalid disposable disk size")
    value = {"schema": "phikernel.native.disk-snapshot.v1", "bytes": len(raw),
             "sha256": hashlib.sha256(raw).hexdigest(),
             "nonzero_sectors": {str(i): raw[i*512:(i+1)*512].hex() for i in range(64)
                                 if any(raw[i*512:(i+1)*512])}}
    destination.write_text(json.dumps(value,indent=2)+"\n")
    return value


def parser_rejections(raw, original, restarted):
    events = [strict_json(line[4:]) for line in raw.splitlines() if line.startswith("PHI ")]
    cases = {"missing-evidence": "", "stale-transcript": restarted}
    mutations = [
        ("wrong-commit", "boot", "commit", "0"*40),
        ("wrong-source", "boot", "source_sha256", "0"*64),
        ("false-ring3", "ring3_entry", "cs", 8),
        ("wrong-process-root", "ring3_entry", "root", 4096),
        ("wrong-CPU-fault", "user_fault", "error", 0),
        ("invalid-handle-admitted", "syscall", "result", 0),
        ("false-ready-mask", "dispatch", "ready_mask", 0),
        ("wrong-scheduled-task", "dispatch", "next", 6),
        ("accounting-mismatch", "process_finish", "cpu_ticks", 999),
        ("resource-leak", "resource_summary", "heap_live", 1),
        ("false-fairness", "scheduler_summary", "max_ready_wait", 999),
        ("hardware-claim", "r02_ready", "hardware_qualified", True),
        ("release-claim", "r02_ready", "release_qualified", True),
        ("unbounded-heap", "heap_probe", "slabs", 9999),
        ("shared-permission-expansion", "shared_map", "writable", True),
        ("integer-for-boolean", "r02_ready", "matter", 1),
    ]
    for label,event_name,key,value in mutations:
        changed = copy.deepcopy(events)
        target = next(e for e in changed if e["event"] == event_name and
                      (event_name != "syscall" or e["result"] < 0))
        target[key] = value
        cases[label] = "\n".join("PHI "+json.dumps(e) for e in changed)
    changed = copy.deepcopy(events)
    changed = [e for e in changed if e["event"] != "process_finish" or e["id"] != 3]
    for i,e in enumerate(changed):
        e["seq"] = i
    cases["missing-fault-cleanup"] = "\n".join("PHI "+json.dumps(e) for e in changed)
    rejected = []
    for label,invalid in cases.items():
        try:
            verify_transcript(invalid,original["build"],original["nonce"],33,False)
        except ValueError:
            rejected.append(label)
        else:
            raise ValueError("invalid R0.2 evidence admitted: "+label)
    return rejected


def suite(out: Path, qemu: str, code: Path, variables: Path, require_clean=False):
    out = out.resolve()
    if out.exists() or not out.is_relative_to(NATIVE / "out"):
        raise ValueError("fresh suite directory under native/out required")
    out.mkdir(parents=True)
    results, manifests = {}, {}
    for mode in ("r02", "r02-permissions", "r02-shared", "r02-storage"):
        manifests[mode] = build(out/mode,mode,True,require_clean)
    for case,mode in (("processes","r02"),("process-restart","r02"),
                      ("permissions","r02-permissions"),("shared","r02-shared")):
        results[case] = execute(out/mode,out/(case+"-run"),qemu,code,variables)
    disk = out/"continuity.img"
    disk.write_bytes(bytes(32768))
    snapshots = {"initial":snapshot(disk,out/"disk-initial.json")}
    for case in ("format","append","prepare","recover","corrupt"):
        target = disk
        if case == "corrupt":
            target = out/"corrupted.img"
            raw = bytearray(disk.read_bytes())
            raw[4*512+70] ^= 1
            target.write_bytes(raw)
            snapshots["corrupt-input"] = snapshot(target,out/"disk-corrupt-input.json")
        results["storage-"+case] = execute(out/"r02-storage",out/("storage-"+case+"-run"),qemu,code,variables,
                                          storage=target,storage_case=case)
        snapshots[case] = snapshot(target,out/("disk-"+case+".json"))
    if len({r["nonce"] for r in results.values()}) != len(results):
        raise ValueError("a VM challenge was reused")
    for case,previous in (("format","initial"),("append","format"),("prepare","append"),("recover","prepare"),("corrupt","corrupt-input")):
        record = results["storage-"+case]["storage"]
        if record["before_sha256"] != snapshots[previous]["sha256"] or record["after_sha256"] != snapshots[case]["sha256"]:
            raise ValueError("broken storage evidence chain")
    if snapshots["recover"]["sha256"] != snapshots["prepare"]["sha256"] or snapshots["corrupt"]["sha256"] != snapshots["corrupt-input"]["sha256"]:
        raise ValueError("recovery or rejection modified the volume")
    original = results["processes"]
    if any(m["commit"] != original["build"]["commit"] or m["source_sha256"] != original["build"]["source_sha256"] for m in manifests.values()):
        raise ValueError("mixed suite source identities")
    rejected = parser_rejections((out/"processes-run/serial.log").read_text(),original,
                                  (out/"process-restart-run/serial.log").read_text())
    summary = {
        "schema":"phikernel.native.r02-suite.v1", "status":"PASS",
        "commit":original["build"]["commit"], "source_sha256":original["build"]["source_sha256"],
        "dirty":original["build"]["dirty"],
        "vm_runs":{name:{k:r[k] for k in ("status","returncode","nonce","serial_sha256")}
                   for name,r in results.items()},
        "builds":{name:{k:m[k] for k in ("commit","source_sha256","efi_sha256","image_sha256","reproducible_two_builds")}
                  for name,m in manifests.items()},
        "disk_snapshots":{name:value["sha256"] for name,value in snapshots.items()},
        "host_parser_rejections":rejected,
        "phase02":"EMULATION_VERIFIED_REFERENCE", "phase03":"EMULATION_VERIFIED_REFERENCE",
        "phase04":"EMULATION_VERIFIED_REFERENCE", "phase05":"IN_PROGRESS",
        "driver_isolated":False, "signed_updates":False,
        "hardware_qualified":False, "release_qualified":False, "authority":"NONE",
    }
    (out/"suite.json").write_text(json.dumps(summary,indent=2)+"\n")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out",type=Path,required=True)
    parser.add_argument("--qemu",default=os.environ.get("QEMU","qemu-system-x86_64"))
    parser.add_argument("--ovmf-code",type=Path,required=True)
    parser.add_argument("--ovmf-vars",type=Path,required=True)
    parser.add_argument("--require-clean",action="store_true")
    args = parser.parse_args()
    print(json.dumps(suite(args.out,args.qemu,args.ovmf_code,args.ovmf_vars,args.require_clean),indent=2))
