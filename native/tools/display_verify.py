"""Independent verifier for isolated ring-3 drawing reference."""
from contracts import strict_json
from r02_verify import FIELDS,STRINGS,BOOLEANS
from framebuffer_suite import validate_layout
EXTRA={
    "display_admit":"pid root pages draw_granted raw_framebuffer_granted",
    "display_call":"pid root op result",
    "display_fault":"pid root vector error address cs",
    "display_finish":"pid root faulted pages_reclaimed owner_pages",
    "display_rect":"pid x y width height color readback",
    "display_complete":"baseline_frames final_frames live_caps draws ticks",
    "framebuffer_ready":"base width height stride bytes pixel_format readback owned_cr3 firmware_services_available",
}
BOOL={"draw_granted","raw_framebuffer_granted","faulted","readback","owned_cr3"}
def require(ok,msg):
    if not ok: raise ValueError("display: "+msg)
def verify(raw,manifest,nonce,returncode,timed_out):
    require(not timed_out and returncode==0 and len(raw)<=1000000,"VM termination")
    events=[]
    for line in raw.splitlines():
        if not line.startswith("PHI "): continue
        e=strict_json(line[4:])
        require(type(e) is dict,"event type")
        name=e.get("event")
        keys=EXTRA.get(name,FIELDS.get(name))
        require(keys is not None and set(e)==set(keys.split())|{"schema","seq","event"},"event fields")
        for k,val in e.items():
            expected=str if k in STRINGS else bool if k in BOOLEANS|BOOL else int
            require(type(val) is expected,"event type "+k)
        require(e["schema"]==1 and e["seq"]==len(events),"sequence")
        events.append(e)
    names=[e["event"] for e in events]
    expected=["boot","memory_map","exit_boot_services","kernel_entry","cpu","owned_context"]+["stack_guard"]*8+[
        "display_admit","display_admit","display_call","display_fault","display_finish",
        "display_call","display_call","display_rect","display_call","display_call","display_call","display_call",
        "display_finish","display_complete","framebuffer_ready"]
    require(names==expected,"missing or extra execution evidence")
    def all_of(name):return [e for e in events if e["event"]==name]
    def one(name):return all_of(name)[0]
    boot=events[0]
    require(all(boot[k]==manifest[k] for k in ("commit","source_sha256","mode")) and boot["nonce"]==nonce and manifest["mode"]=="r04-display-service","boot identity")
    mm=one("memory_map")
    require(mm["descriptors"]>0 and mm["descriptor_size"]>=40 and mm["descriptor_version"]==1 and mm["conventional_pages"]>=512 and mm["attempt"]==0,"map")
    require(one("exit_boot_services")["status"]==one("exit_boot_services")["attempt"]==0,"handoff")
    require(not one("kernel_entry")["firmware_services_available"] and not one("kernel_entry")["linux_present"],"native entry")
    require(all(one("cpu")[k] for k in ("long_mode","nx","apic")),"CPU")
    ctx=one("owned_context")
    require(ctx["gdtr"]>0 and ctx["tr"]==40 and ctx["cs"]==8 and ctx["stack_low"]<=ctx["rsp"]<ctx["stack_high"] and ctx["guard_pages"]==8
            and not ctx["firmware_stack"] and not ctx["firmware_gdt"],"owned context")
    guards=all_of("stack_guard")
    require(len({e["address"] for e in guards})==8 and all(e["address"]%4096==0 and e["error"]==0 and e["ist"]==1 and e["recovered"] for e in guards),"guard evidence")
    verify_commands(all_of("display_admit"),all_of("display_call"),one("display_fault"),all_of("display_finish"),one("display_rect"),one("display_complete"),events[-1])
    return events
def verify_commands(admit,calls,fault,finish,rect,complete,layout):
    validate_layout(layout)
    require(len(admit)==len(finish)==2 and [e["pid"] for e in admit]==[200,201],"process identity")
    roots={e["pid"]:e["root"] for e in admit}
    require(len(set(roots.values()))==2 and all(0<r<1<<30 and r%4096==0 for r in roots.values()),"distinct roots")
    require([e["draw_granted"] for e in admit]==[False,True] and all(not e["raw_framebuffer_granted"] and e["pages"]>0 for e in admit),"authority")
    require([(e["pid"],e["op"],e["result"]) for e in calls]==[
        (200,0x360,-13),(201,0x360,-14),(201,0x360,-22),(201,0x360,0),(201,0x361,0),(201,0x360,-13),(201,0x362,0)]
        and all(e["root"]==roots[e["pid"]] for e in calls),"owner, pointer, bounds, draw, revoke and stale checks")
    require((fault["pid"],fault["root"],fault["vector"],fault["error"],fault["address"],fault["cs"])==(200,roots[200],14,7,layout["base"],27),"actual ring-3 direct write denial")
    require((rect["pid"],rect["x"],rect["y"],rect["width"],rect["height"],rect["color"],rect["readback"])==(201,160,192,96,36,0xe8ad55,True),"draw receipt")
    require(admit[0]["seq"]<admit[1]["seq"]<calls[0]["seq"]<fault["seq"]<finish[0]["seq"]<calls[1]["seq"]<calls[2]["seq"]<rect["seq"]<calls[3]["seq"]<calls[4]["seq"]<calls[5]["seq"]<calls[6]["seq"]<finish[1]["seq"]<complete["seq"]<layout["seq"],"receipt ordering")
    require(all(e["pid"]==a["pid"] and e["root"]==a["root"] and e["pages_reclaimed"]==a["pages"] and e["owner_pages"]==0 for e,a in zip(finish,admit)) and [e["faulted"] for e in finish]==[True,False],"reclamation")
    require(complete["baseline_frames"]==complete["final_frames"]>0 and complete["live_caps"]==0 and complete["draws"]==1 and 0<=complete["ticks"]<=128,"final resource accounting")
