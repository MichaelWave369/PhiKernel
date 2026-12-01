"""Independent bounded ring-3 input evidence and external challenge validation."""
from contracts import strict_json
from r02_verify import FIELDS,STRINGS,BOOLEANS
from keyboard_verify import verify_keyboard_irq
EXTRA={
"input_admit":"pid root pages input_granted draw_granted raw_io",
"input_call":"pid root op result",
"input_fault":"pid root vector error port cs",
"input_finish":"pid root faulted pages_reclaimed owner_pages",
"input_wait":"pid root index tick",
"input_deliver":"pid root index digit tick bytes",
"input_complete":"baseline_frames final_frames live_caps delivered draws",
"keyboard_irq_route":"gsi vector destination pins edge active_high pic_masked",
"keyboard_ready":"base width height stride bytes pixel_format readback owned_cr3 firmware_services_available translated_set polling tick",
"keyboard_irq_byte":"index vector scan status isr eoi_clear",
"keyboard_event":"index make break digit tick",
"keyboard_irq_retired":"vector received consumed masked pending in_service controller_irq_disabled",
"keyboard_complete":"count elapsed_ticks controller_disabled",
"framebuffer_ready":"base width height stride bytes pixel_format readback owned_cr3 firmware_services_available",
}
BOOL=set("input_granted draw_granted raw_io faulted edge active_high pic_masked readback owned_cr3 polling isr eoi_clear masked pending in_service controller_irq_disabled controller_disabled".split())
def require(ok,msg):
    if not ok:raise ValueError("input client: "+msg)
def verify(raw,manifest,nonce,returncode,timed_out):
    require(not timed_out and returncode==0 and len(raw)<=1000000,"termination")
    events=[]
    for line in raw.splitlines():
        if not line.startswith("PHI "):continue
        e=strict_json(line[4:]);require(type(e) is dict,"event")
        keys=EXTRA.get(e.get("event"),FIELDS.get(e.get("event")))
        require(keys is not None and set(e)==set(keys.split())|{"event","seq","schema"},"fields")
        for k,value in e.items():
            require(type(value) is (str if k in STRINGS else bool if k in BOOLEANS|BOOL else int),"type "+k)
        require(e["seq"]==len(events) and e["schema"]==1,"sequence");events.append(e)
    prefix=["boot","memory_map","exit_boot_services","kernel_entry","cpu","owned_context"]+["stack_guard"]*8
    require([e["event"] for e in events[:14]]==prefix,"boot sequence")
    boot,mm,exit,entry,cpu,ctx=events[:6]
    require(all(boot[k]==manifest[k] for k in ("commit","source_sha256","mode")) and boot["nonce"]==nonce and manifest["mode"]=="r04-input-client","identity")
    require(mm["descriptors"]>0 and mm["descriptor_size"]>=40 and mm["descriptor_version"]==1 and mm["conventional_pages"]>=512 and mm["attempt"]==exit["attempt"]==exit["status"]==0,"handoff")
    require(not entry["firmware_services_available"] and not entry["linux_present"] and all(cpu[k] for k in ("long_mode","nx","apic")),"native")
    require(ctx["gdtr"]>0 and ctx["tr"]==40 and ctx["cs"]==8 and ctx["stack_low"]<=ctx["rsp"]<ctx["stack_high"] and ctx["guard_pages"]==8 and not ctx["firmware_stack"] and not ctx["firmware_gdt"],"owned context")
    guards=events[6:14]
    require(len({e["address"] for e in guards})==8 and all(e["address"]%4096==0 and e["error"]==0 and e["ist"]==1 and e["recovered"] for e in guards),"guard")
    verify_input(events)
    return events
def verify_input(events,digits=None,host=None):
    names=["input_admit","input_admit","input_call","input_fault","input_finish","keyboard_irq_route","input_call","input_wait","keyboard_ready"]
    names+=["keyboard_irq_byte","keyboard_irq_byte","input_deliver","input_call","keyboard_event"]
    names+=["input_wait","keyboard_irq_byte","keyboard_irq_byte","input_deliver","input_call","keyboard_event"]*5
    names+=["keyboard_irq_retired","input_call","input_call","input_call","input_call","input_finish","input_complete","keyboard_complete","framebuffer_ready"]
    require([e["event"] for e in events[14:]]==names,"execution sequence")
    def rows(name):return [e for e in events if e["event"]==name]
    admit=rows("input_admit");finish=rows("input_finish");calls=rows("input_call")
    require([e["pid"] for e in admit]==[210,211] and len({e["root"] for e in admit})==2 and all(0<e["root"]<1<<30 and e["root"]%4096==0 and e["pages"]>0 and not e["raw_io"] for e in admit),"processes")
    roots={e["pid"]:e["root"] for e in admit}
    require([(e["input_granted"],e["draw_granted"]) for e in admit]==[(False,False),(True,True)],"grants")
    require([(e["pid"],e["op"],e["result"]) for e in calls]==[(210,0x370,-13),(211,0x370,-14)]+[(211,0x371,0)]*6+[(211,0x372,0),(211,0x370,-13),(211,0x371,-13),(211,0x373,0)] and all(e["root"]==roots[e["pid"]] for e in calls),"capability and pointer calls")
    fault=rows("input_fault")[0]
    require((fault["pid"],fault["root"],fault["vector"],fault["error"],fault["port"],fault["cs"])==(210,roots[210],13,0,96,27),"actual port denial")
    require(all(e["pid"]==a["pid"] and e["root"]==a["root"] and e["pages_reclaimed"]==a["pages"] and e["owner_pages"]==0 for e,a in zip(finish,admit)) and [e["faulted"] for e in finish]==[True,False],"reclaim")
    waits,delivered,pairs=rows("input_wait"),rows("input_deliver"),rows("keyboard_event")
    for i,(w,d,p) in enumerate(zip(waits,delivered,pairs)):
        require(w["pid"]==d["pid"]==211 and w["root"]==d["root"]==roots[211] and w["index"]==d["index"]==p["index"]==i and d["bytes"]==1 and d["digit"]==p["digit"] and w["tick"]<=d["tick"]<=p["tick"] and w["seq"]<d["seq"]<calls[2+i]["seq"]<p["seq"],"delivery and application draw")
    c=rows("input_complete")[0]
    require(c["baseline_frames"]==c["final_frames"]>0 and (c["live_caps"],c["delivered"],c["draws"])==(0,6,6),"accounting")
    names={"keyboard_irq_route","keyboard_ready","keyboard_irq_byte","keyboard_event","keyboard_irq_retired","keyboard_complete","framebuffer_ready"}
    return verify_keyboard_irq([e for e in events if e["event"] in names],digits,host)
