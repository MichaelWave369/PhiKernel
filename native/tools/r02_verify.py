"""Closed R0.2 evidence contract and independent replay of the reference schedule.

This validates captured execution, never creates serial evidence. It assumes an
honest compiler and VM host, exactly as the R0.1 verifier does.
"""
from contracts import strict_json
import binascii

USER = 0x100000000
CODE, DATA = USER + 0x1000, USER + 0x3000
FIELDS = {
    "boot": "source_sha256 commit mode nonce",
    "memory_map": "descriptors descriptor_size descriptor_version conventional_pages attempt",
    "exit_boot_services": "attempt status",
    "kernel_entry": "firmware_services_available linux_present",
    "cpu": "long_mode nx apic",
    "owned_context": "gdtr tr cs rsp stack_low stack_high guard_pages firmware_stack firmware_gdt",
    "stack_guard": "address error ist recovered",
    "heap_probe": "slabs slab_bytes reclaimed zeroed owner_denied stale_denied exhaustion_denied",
    "process_admit": "id owner root code stack_low stack_high pages state",
    "scheduler_start": "source processes quantum_ticks budget_ticks kernel_preemptible smp",
    "dispatch": "previous next ready_mask tick reason",
    "ring3_entry": "id cs ss root rip rsp gpr_fp_simd_checked",
    "process_block": "id tick until reason",
    "process_wake": "id tick reason",
    "syscall": "id number result tick",
    "user_fault": "id vector error address rip cs root expected",
    "ipc_delivery": "receiver sender bytes tick",
    "shared_map": "id address writable root capability_checked",
    "user_report": "id cpu_ticks progress context_checks",
    "process_finish": "id state reason code tick cpu_ticks blocked_ticks pages_reclaimed user_heap_pages caps_removed messages_reclaimed shared_removed context_checks",
    "scheduler_summary": "ticks cpu_ticks idle_ticks preemptions max_ready_wait starvation_bound faults_contained healthy_completed denials",
    "resource_summary": "baseline_frames final_frames heap_live caps_live messages_live shared_live reused_frame_zero",
    "r02_ready": "matter time minimal_boundaries cpl hardware_qualified release_qualified",
    "block_device": "bus device function vendor device_id root_bus_functions sectors queue_size flush driver_isolated iommu",
    "block_probe": "port queue_size features bar",
    "block_shutdown": "operations reset bus_master_disabled",
    "journal_state": "valid_mask generation blank bounds_denied authority_restored",
    "journal_action": "action generation payload_crc32 authority_restored signed_update",
    "panic": "code",
}
STRINGS = set("event source_sha256 commit mode nonce state source reason action code".split())
BOOLEANS = set("firmware_services_available linux_present long_mode nx apic firmware_stack firmware_gdt recovered reclaimed zeroed owner_denied stale_denied exhaustion_denied kernel_preemptible smp gpr_fp_simd_checked expected reused_frame_zero matter time minimal_boundaries hardware_qualified release_qualified writable capability_checked flush driver_isolated iommu reset bus_master_disabled blank bounds_denied authority_restored signed_update".split())


def require(condition, message):
    if not condition:
        raise ValueError("R0.2: " + message)


def verify(raw, manifest, nonce, returncode, timed_out, storage_case=None):
    negative_storage = storage_case == "corrupt"
    require(not timed_out and returncode == (35 if negative_storage else 33), "VM did not complete as expected")
    require(len(raw) <= 1_000_000, "oversized transcript")
    events = []
    for line in raw.splitlines():
        if not line.startswith("PHI "):
            continue
        event = strict_json(line[4:])
        require(type(event) is dict, "event must be an object")
        name = event.get("event")
        require(type(name) is str and name in FIELDS, "unexpected event")
        require(set(event) == set(FIELDS[name].split()) | {"schema", "seq", "event"}, "unexpected fields")
        for key, value in event.items():
            kind = str if key in STRINGS and (key != "code" or name == "panic") else bool if key in BOOLEANS else int
            require(type(value) is kind, "wrong type: " + key)
        require(event["schema"] == 1 and event["seq"] == len(events), "sequence or schema")
        events.append(event)
    require(len(events) > 40, "missing execution")
    original_events = events
    if manifest["mode"] == "r02-storage":
        storage_start = next((j for j,e in enumerate(events) if e["event"] == "block_probe"),-1)
        require(storage_start > 24, "missing actual storage device")
        storage_events = events[storage_start:] if negative_storage else events[storage_start:-3]
        verify_storage(storage_events,storage_case)
        events = events[:storage_start] + ([] if negative_storage else events[-3:])
    else:
        require(storage_case is None, "storage scenario on a non-storage image")
    require([e["event"] for e in events[:6]] == ["boot", "memory_map", "exit_boot_services", "kernel_entry", "cpu", "owned_context"], "boot order")
    for key, expected in [("source_sha256", manifest["source_sha256"]), ("commit", manifest["commit"]), ("mode", manifest["mode"]), ("nonce", nonce)]:
        require(events[0][key] == expected, "boot identity: " + key)
    memory_map, handoff, entry, cpu, owned = events[1:6]
    require(memory_map["descriptors"] > 0 and memory_map["descriptor_size"] >= 40 and memory_map["descriptor_version"] == 1 and memory_map["conventional_pages"] >= 512 and memory_map["attempt"] == 0, "firmware memory map")
    require(handoff["status"] == 0 and handoff["attempt"] == 0 and entry["firmware_services_available"] is False and entry["linux_present"] is False, "firmware handoff")
    require(all(cpu[k] is True for k in ("long_mode", "nx", "apic")), "CPU features")
    require(owned["gdtr"] > 0 and owned["tr"] == 40 and owned["cs"] == 8 and owned["stack_low"] < owned["rsp"] < owned["stack_high"] and owned["stack_high"]-owned["stack_low"] == 65536 and owned["guard_pages"] == 8 and owned["firmware_stack"] is False and owned["firmware_gdt"] is False, "owned descriptor/stack evidence")
    guards = events[6:14]
    require(all(e["event"] == "stack_guard" and e["address"] % 4096 == 0 and e["error"] == 0 and e["ist"] == 1 and e["recovered"] is True for e in guards), "CPU stack guard evidence")
    require(len({e["address"] for e in guards}) == 8 and owned["stack_low"]-4096 in {e["address"] for e in guards} and owned["stack_high"] in {e["address"] for e in guards}, "distinct owned stack guards")
    heap = events[14]
    require(heap["event"] == "heap_probe" and heap["slabs"] == 128 and heap["slab_bytes"] == 256 and all(heap[k] is True for k in ("reclaimed", "zeroed", "owner_denied", "stale_denied", "exhaustion_denied")), "bounded heap lifecycle")
    admitted = events[15:23]
    require([e["event"] for e in admitted] == ["process_admit"]*8 and [e["id"] for e in admitted] == list(range(8)), "admission order")
    roots = [e["root"] for e in admitted]
    require(len(set(roots)) == 8 and all(r > 0 and r < 1<<30 and r%4096 == 0 for r in roots), "independent roots")
    for i, event in enumerate(admitted):
        require(event["owner"] == i+100 and event["code"] == CODE and event["stack_low"] == USER+0x8000 and event["stack_high"] == USER+0xa000 and event["pages"] == (9 if i == 2 else 8) and event["state"] == "RUNNABLE", "process ownership/layout")
    start = events[23]
    require(start["event"] == "scheduler_start" and start["source"] == "xAPIC" and start["processes"] == 8 and start["quantum_ticks"] == 1 and start["budget_ticks"] == 6 and start["kernel_preemptible"] is False and start["smp"] is False, "scheduler scope")
    states, cpu_ticks, blocked, since = ["RUNNABLE"]*8, [0]*8, [0]*8, [0]*8
    waiting, armed, finished, faulted, reports = {}, set(), set(), set(), set()
    current, cursor, tick, idle_ticks, maximum, preemptions = None, 7, 0, 0, 0, 0
    negative, deliveries, mapped = [], 0, set()

    def advance(target):
        nonlocal tick, idle_ticks
        require(target == tick or target == tick+1, "non-monotonic or skipped timer tick")
        if target == tick:
            return
        tick = target
        if current is None:
            idle_ticks += 1
        else:
            require(states[current] == "RUNNING", "CPU time charged to inactive process")
            cpu_ticks[current] += 1
        for j in range(8):
            if states[j] == "BLOCKED":
                blocked[j] += 1
            if states[j] == "RUNNABLE":
                require(tick-since[j] <= 8, "starvation bound exceeded")

    for event in (events[24:] if negative_storage else events[24:-3]):
        name = event["event"]
        if "tick" in event:
            advance(event["tick"])
        i = event.get("id")
        if i is not None:
            require(0 <= i < 8, "task index")
        if name == "dispatch":
            require(event["previous"] == (-1 if current is None else current), "interrupted task identity")
            if event["reason"] == "timer":
                if current is not None and states[current] == "RUNNING":
                    states[current] = "RUNNABLE"
                    since[current] = tick
                    preemptions += 1
            elif event["reason"] == "start":
                require(event["seq"] == 24 and tick == 0 and current is None, "scheduler start")
            else:
                require(event["reason"] in {"syscall", "fault"} and current is not None and states[current] in {"BLOCKED", "TERMINATED", "FAULTED"}, "invalid scheduling transition")
            mask = sum(1<<j for j in range(8) if states[j] == "RUNNABLE")
            require(mask == event["ready_mask"], "ready mask diverged")
            chosen = next(((cursor+d)%8 for d in range(1,9) if mask & (1<<((cursor+d)%8))), None)
            require(event["next"] == (-1 if chosen is None else chosen), "round-robin choice diverged")
            current = chosen
            if chosen is not None:
                maximum = max(maximum,tick-since[chosen])
                states[chosen] = "RUNNING"
                cursor = chosen
        elif name == "ring3_entry":
            require(i == current and i not in armed and event["cs"] == 27 and event["ss"] == 35 and event["root"] == roots[i] and CODE <= event["rip"] < CODE+4096 and USER+0x8000 <= event["rsp"] <= USER+0xa000 and event["gpr_fp_simd_checked"] is True, "actual ring-3 entry")
            armed.add(i)
        elif name == "process_block":
            require(i == current and states[i] == "RUNNING" and event["reason"] in {"SLEEP", "RECEIVE"}, "blocking lifecycle")
            if event["reason"] == "SLEEP":
                require(tick < event["until"] <= tick+16, "bounded wait")
            else:
                require(i == 0 and event["until"] == 0, "IPC wait")
            states[i] = "BLOCKED"
            waiting[i] = (event["reason"], event["until"])
        elif name == "process_wake":
            require(states[i] == "BLOCKED" and i in waiting, "waking inactive task")
            reason, until = waiting.pop(i)
            require((reason == "SLEEP" and event["reason"] == "SLEEP" and tick == until) or (reason == "RECEIVE" and event["reason"] == "IPC" and deliveries == 1), "wait completion")
            states[i] = "RUNNABLE"
            since[i] = tick
        elif name == "syscall":
            require(i == current and i in armed and states[i] == "RUNNING", "syscall caller")
            if event["result"] < 0:
                negative.append((i,event["number"],event["result"]))
        elif name == "ipc_delivery":
            require(event["receiver"] == 0 and event["sender"] == current == 2 and event["bytes"] == 5 and states[0] == "BLOCKED", "IPC authority/delivery")
            deliveries += 1
        elif name == "shared_map":
            allowed = {0,2,5} if manifest["mode"] == "r02-shared" else {0,2}
            require(i == current and i in allowed and i not in mapped and event["address"] == USER+0x6000 and event["root"] == roots[i] and event["capability_checked"] is True and event["writable"] == (i == 2), "shared-memory capability")
            mapped.add(i)
        elif name == "user_fault":
            require(i == current and i in armed and i not in faulted and i in {3,4,5,6} and event["cs"] == 27 and event["root"] == roots[i] and event["expected"] is True, "fault context")
            permissions = manifest["mode"] == "r02-permissions"
            shared = manifest["mode"] == "r02-shared"
            expected = {3:(14,7 if permissions else 5),4:(14,4),5:(14,7 if permissions or shared else 21),6:(13,0)}[i]
            require((event["vector"],event["error"]) == expected, "CPU privilege fault bits")
            if i == 3:
                require(0 < event["address"] < 1<<32, "supervisor fault address")
            elif i in {4,5}:
                address = (USER+0x7000 if permissions else USER+0x6000 if shared else USER+0x5000) if i == 4 else (CODE if permissions else USER+0x6000 if shared else DATA+128)
                require(event["address"] == address, "isolated fault address")
            faulted.add(i)
        elif name == "user_report":
            require(i == current and i in {0,1,2} and i not in reports and event["cpu_ticks"] == cpu_ticks[i] >= 4 and event["progress"] > 0 and event["context_checks"] > 4, "healthy process execution")
            reports.add(i)
        elif name == "process_finish":
            require(i == current and i in armed and i not in finished and event["code"] == 0 and event["cpu_ticks"] == cpu_ticks[i] and event["blocked_ticks"] == blocked[i] and event["context_checks"] > 0, "termination/accounting")
            expected_reason = "EXIT" if i < 3 else "CPU_BUDGET" if i == 7 else "CPU_FAULT"
            require(event["reason"] == expected_reason and event["state"] == ("FAULTED" if i in {3,4,5,6} else "TERMINATED"), "fault/exit disposition")
            require((i >= 3 or i in reports) and (i not in {3,4,5,6} or i in faulted) and (i != 7 or cpu_ticks[i] == 6), "unproven completion")
            heap_pages = 4 if i in {1,2} else 0
            cap_count = {0:2,1:1,2:3,5:1 if manifest["mode"] == "r02-shared" else 0}.get(i,0)
            require(event["user_heap_pages"] == heap_pages and event["pages_reclaimed"] == admitted[i]["pages"]+heap_pages and event["caps_removed"] == cap_count and event["messages_reclaimed"] == (4 if i == 2 else 0) and event["shared_removed"] == (1 if i in mapped else 0), "resource reclamation")
            states[i] = event["state"]
            finished.add(i)
        else:
            raise ValueError("R0.2: event outside runtime contract")
    require(armed == finished == set(range(8)) and faulted == {3,4,5,6} and reports == {0,1,2} and deliveries == 1 and all(s in {"TERMINATED", "FAULTED"} for s in states), "incomplete process lifecycle")
    required_negative = [(1,6,-12),(1,7,-22),(1,7,-22),(2,6,-12),(2,7,-22),(2,7,-22), (1,0xdead,-38),(1,3,-9),(1,3,-110),(2,4,-13),(2,3,-13),(2,3,-14),(2,3,-11),(2,3,-128), (1,11,-13),(1,12,-13),(2,12,-13),(2,12,-22)]
    require(sorted(negative) == sorted(required_negative), "missing negative syscall tests")
    if negative_storage:
        require(tick <= 128 and idle_ticks > 0 and preemptions >= 6 and maximum <= 8, "incomplete schedule before storage rejection")
        return original_events
    summary, resources, ready = events[-3:]
    require([e["event"] for e in events[-3:]] == ["scheduler_summary", "resource_summary", "r02_ready"], "final acceptance order")
    require(summary["ticks"] == tick <= 128 and summary["cpu_ticks"] == sum(cpu_ticks) and summary["idle_ticks"] == idle_ticks > 0 and sum(cpu_ticks)+idle_ticks == tick and summary["preemptions"] == preemptions >= 6 and summary["max_ready_wait"] == maximum <= 8 and summary["starvation_bound"] == 8 and summary["faults_contained"] == 4 and summary["healthy_completed"] == 3 and summary["denials"] == len(negative), "scheduler summary diverged")
    require(resources["baseline_frames"] == resources["final_frames"] > 0 and all(resources[k] == 0 for k in ("heap_live", "caps_live", "messages_live", "shared_live")) and resources["reused_frame_zero"] is True, "resource leak")
    require(all(ready[k] is True for k in ("matter", "time", "minimal_boundaries")) and ready["cpl"] == 3 and ready["hardware_qualified"] is False and ready["release_qualified"] is False, "unsupported readiness claim")
    return original_events


def verify_storage(events, case):
    require(case in {"format", "append", "prepare", "recover", "corrupt"}, "unknown storage scenario")
    expected_names = ["block_probe", "block_device", "journal_state"] + (["block_shutdown", "panic"] if case == "corrupt" else ["journal_action", "block_shutdown"])
    require([e["event"] for e in events] == expected_names, "storage execution order")
    probe, device, state = events[:3]
    require(0 < probe["port"] <= 65500 and probe["bar"] == probe["port"]+1 and probe["queue_size"] == device["queue_size"] and probe["features"] & (1<<9) != 0 and probe["features"] & (1<<5) == 0, "bounded legacy interface probe")
    require((device["bus"],device["device"],device["function"],device["vendor"],device["device_id"],device["sectors"]) == (0,5,0,6900,4097,64) and device["root_bus_functions"] >= 2 and device["queue_size"] in {4,8,16,32,64,128,256,512,1024} and device["flush"] is True and device["driver_isolated"] is False and device["iommu"] is False, "storage reference device or false driver qualification")
    expected_state = {"format":(0,0,True),"append":(1,1,False),"prepare":(3,2,False),"recover":(2,2,False),"corrupt":(0,0,False)}[case]
    require((state["valid_mask"],state["generation"],state["blank"]) == expected_state and state["bounds_denied"] is True and state["authority_restored"] is False, "journal recovery state")
    shutdown = events[3] if case == "corrupt" else events[4]
    operations = {"format":10,"append":10,"prepare":7,"recover":4,"corrupt":4}[case]
    require(shutdown["operations"] == operations and shutdown["reset"] is True and shutdown["bus_master_disabled"] is True, "driver shutdown")
    if case == "corrupt":
        require(events[-1]["code"] == "STORAGE_NO_VALID_ROOT", "wrong corrupted-volume failure")
    else:
        action = events[3]
        expected = {"format":("COMMIT",1),"append":("COMMIT",2),"prepare":("PREPARE_ONLY",3),"recover":("RECOVER",2)}[case]
        require((action["action"],action["generation"]) == expected and action["payload_crc32"] == binascii.crc32(b"PhiKernel native continuity: data != authority") and action["authority_restored"] is False and action["signed_update"] is False, "journal action/authority")
