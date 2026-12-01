"""Independent keyboard transcript and visible-digit witness."""
GLYPHS=(0x7b6f,0x2492,0x73e7,0x73cf,0x5bc9,0x79cf,0x79ef,0x7249,0x7bef,0x7bcf)
def input_pixel(x,y,digits,background):
    if not 160<=x<160+6*32 or not 192<=y<232: return background
    index,dx=divmod(x-160,32)
    if dx>=24: return background
    bit=14-((y-192)//8*3+dx//8)
    return 0xe8ad55 if GLYPHS[int(digits[index])]&(1<<bit) else 0x10202d

def verify_keyboard(events,digits=None,host_input=None):
    from framebuffer_suite import validate_layout
    if len(events)!=9 or [e["event"] for e in events]!=["keyboard_ready"]+["keyboard_event"]*6+["keyboard_complete","framebuffer_ready"]:
        raise ValueError("keyboard sequence")
    initial,*rest=events
    keys,complete,final=rest[:6],rest[6],rest[7]
    validate_layout(initial); validate_layout(final)
    if any(initial[k]!=final[k] for k in ("base","width","height","stride","bytes","pixel_format")) or initial["translated_set"]!=1 or initial["polling"] is not True:
        raise ValueError("keyboard layout or mode")
    last=initial["tick"]
    actual=""
    for i,e in enumerate(keys):
        make=e["make"]
        if not 2<=make<=11 or e["break"]!=(make|128) or e["digit"]!=(0 if make==11 else make-1) or e["index"]!=i or not last<=e["tick"]<initial["tick"]+2048:
            raise ValueError("keyboard scan pair or time")
        actual+=str(e["digit"]); last=e["tick"]
    if complete["count"]!=6 or complete["controller_disabled"] is not True or not last-initial["tick"]<=complete["elapsed_ticks"]<2048:
        raise ValueError("keyboard shutdown")
    if digits is not None:
        if actual!=digits: raise ValueError("fresh host challenge mismatch")
        expected=[{"type":"key","data":{"down":down,"key":{"type":"qcode","data":key}}} for key in digits for down in (True,False)]
        if host_input!=expected: raise ValueError("host input sequence mismatch")
    elif host_input is not None: raise ValueError("unbound host events")
    return actual
