"""Independent PS/2 pointer packet, host challenge and visual witness."""
import secrets

def host_steps():
    def delta(sign):return sign*(8+secrets.randbelow(25))
    return [
        {"dx":delta(1),"dy":delta(-1),"down":None},
        {"dx":delta(-1),"dy":delta(1),"down":None},
        {"dx":0,"dy":0,"down":True},
        {"dx":delta(1),"dy":delta(1),"down":None},
        {"dx":0,"dy":0,"down":False},
    ]

def qmp_events(step):
    events=[]
    for axis in ("x","y"):
        if step["d"+axis]:events.append({"type":"rel","data":{"axis":axis,"value":step["d"+axis]}})
    if step["down"] is not None:events.append({"type":"btn","data":{"button":"left","down":step["down"]}})
    if not events:raise ValueError("empty pointer step")
    return events

def validate_pointer_state(p,w,h):
    if type(p["x"]) is not int or type(p["y"]) is not int or type(p["down"]) is not bool or type(p["clicks"]) is not int or not (8<=p["x"]<=w-9 and 56<=p["y"]<=h-45 and 0<=p["clicks"]<=1):
        raise ValueError("pointer bounds or state")

def apply_step(p,step,w,h):
    down=p["down"] if step["down"] is None else step["down"]
    return {"x":min(w-9,max(8,p["x"]+step["dx"])),"y":min(h-45,max(56,p["y"]+step["dy"])),
            "down":down,"clicks":p["clicks"]+int(p["down"] and not down)}

def pointer_pixel(x,y,p,background):
    if 144<=x<176 and 16<=y<32:return 0x36bca0 if p["clicks"] else 0x314b60
    dx,dy=abs(x-p["x"]),abs(y-p["y"])
    if dx<=6 and dy<=6 and (dx<=1 or dy<=1):return 0xe8ad55 if p["down"] else 0xffffff
    return background

def decode(flags,x,y):
    if not all(type(v) is int and 0<=v<=255 for v in (flags,x,y)) or not flags&8 or flags&0xc6:
        raise ValueError("malformed or overflowing PS/2 packet")
    dx=x-(256 if flags&16 else 0)
    dy=-(y-(256 if flags&32 else 0))
    if not (-127<=dx<=127 and -127<=dy<=127):raise ValueError("unsupported relative delta")
    return dx,dy,bool(flags&1)

def verify_pointer(events,steps=None,host=None):
    from framebuffer_suite import validate_layout
    if [e["event"] for e in events]!=["pointer_ready"]+["pointer_event"]*5+["pointer_complete","framebuffer_ready"]:
        raise ValueError("pointer sequence")
    start=events[0];end=events[-2];final=events[-1]
    validate_layout(start);validate_layout(final)
    w,h=start["width"],start["height"]
    if any(start[k]!=final[k] for k in ("base","width","height","stride","bytes","pixel_format")) or start["device_id"]!=0 or start["polling"] is not True:
        raise ValueError("pointer layout or mode")
    p=dict(x=w//2,y=h//2,down=False,clicks=0)
    if any(start[k]!=v for k,v in p.items()):raise ValueError("initial pointer")
    if steps is not None:
        if len(steps)!=5 or host!=[qmp_events(s) for s in steps]:raise ValueError("host event binding")
        if [s["down"] for s in steps]!=[None,None,True,None,False]:raise ValueError("host button sequence")
        for i,s in enumerate(steps):
            if i in (2,4):
                if s["dx"] or s["dy"]:raise ValueError("host button motion")
            elif not (8<=abs(s["dx"])<=32 and 8<=abs(s["dy"])<=32):raise ValueError("host movement")
    elif host is not None:raise ValueError("unbound host events")
    last=start["tick"]
    for i,e in enumerate(events[1:6]):
        dx,dy,down=decode(e["flags"],e["raw_x"],e["raw_y"])
        if (e["dx"],e["dy"],e["down"])!=(dx,dy,down) or e["index"]!=i or e["readback"] is not True or not last<=e["tick"]<start["tick"]+2048:
            raise ValueError("pointer receipt")
        if down!=[False,False,True,True,False][i] or (i in (2,4) and (dx or dy)) or (i not in (2,4) and (not dx or not dy)):
            raise ValueError("button and movement sequence")
        p=apply_step(p,dict(dx=dx,dy=dy,down=down),w,h)
        validate_pointer_state(p,w,h)
        if any(e[k]!=v for k,v in p.items()):raise ValueError("pointer state")
        if steps is not None:
            s=steps[i]
            if (dx,dy)!=(s["dx"],s["dy"]) or (s["down"] is not None and s["down"]!=down):raise ValueError("fresh host delta mismatch")
        last=e["tick"]
    if end["count"]!=5 or end["clicks"]!=1 or p["clicks"]!=1 or p["down"] or end["controller_disabled"] is not True or not last-start["tick"]<=end["elapsed_ticks"]<2048:
        raise ValueError("pointer shutdown")
    return p
