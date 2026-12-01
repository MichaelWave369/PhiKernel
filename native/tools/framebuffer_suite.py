"""Fresh actual QEMU VGA display witness. Independent full-screen RGB check."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
from build import NATIVE, build
from run import digest, verify_artifacts, verify_transcript

def validate_layout(e):
    base,w,h,stride,size,fmt=(e[k] for k in ("base","width","height","stride","bytes","pixel_format"))
    if not all(type(n) is int for n in (base,w,h,stride,size,fmt)):
        raise ValueError("wrong display layout types")
    if not (0x80000000 <= base <= (1<<32)-0x1000000 and base%0x1000000==0
            and 640<=w<=1920 and 480<=h<=1200 and w<=stride<=2048
            and stride*h*4<=size<=0x1000000 and fmt in (0,1)
            and e["readback"] is True and e["owned_cr3"] is True
            and e["firmware_services_available"] is False):
        raise ValueError("invalid bounded framebuffer layout")

def rgb(x,y,w,h,nonce):
    if y<48: return 0x36bca0 if x<112 else 0x172b3d
    if y>=h-36: return 0x172b3d
    if x<128:
        return 0x28495b if 16<=x<112 and 64<=y<256 and (y-64)%48<30 else 0x122330
    if 144<=x<528 and 112<=y<160:
        if (x-144)%12>=10 or (y-112)%12>=10: return 0x10202d
        return 0x67e8bd if int(nonce[(x-144)//12],16)&(1<<((y-112)//12)) else 0x314b60
    dx,dy=abs(x-(w//2+48)),abs(y-(h//2+30))
    if 48**2<=dx*dx+dy*dy<=58**2 or dx<=6 and dy<=79: return 0x36bca0
    return 0x1c3445 if 144<=x<w-16 and 72<=y<h-52 else 0x10202d

def verify_screen(raw,e,nonce,*,display_service=False, digits=None, pointer=None):
    validate_layout(e)
    if not re.fullmatch("[0-9a-f]{32}",nonce): raise ValueError("bad screen nonce")
    m=re.match(rb"P6\n([0-9]+) ([0-9]+)\n255\n",raw)
    w,h=e["width"],e["height"]
    if not m or tuple(map(int,m.groups()))!=(w,h) or len(raw)-m.end()!=w*h*3:
        raise ValueError("invalid PPM dimensions or size")
    if digits is not None and (not re.fullmatch("[0-9]{6}",digits) or display_service):
        raise ValueError("invalid keyboard screen challenge")
    if pointer is not None and (digits is not None or display_service): raise ValueError("mixed screenshot profiles")
    from pointer_verify import pointer_pixel,validate_pointer_state
    if pointer is not None: validate_pointer_state(pointer,w,h)
    from keyboard_verify import input_pixel
    data=memoryview(raw)[m.end():]
    for y in range(h):
        row=b"".join((pointer_pixel(x,y,pointer,rgb(x,y,w,h,nonce)) if pointer is not None else input_pixel(x,y,digits,rgb(x,y,w,h,nonce)) if digits is not None else 0xe8ad55 if display_service and 160<=x<256 and 192<=y<228 else rgb(x,y,w,h,nonce)).to_bytes(3,"big") for x in range(w))
        if data[y*w*3:(y+1)*w*3]!=row:
            raise ValueError("visible framebuffer mismatch at row "+str(y))

class Qmp:
    def __init__(self,path):
        self.s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        self.s.settimeout(5); self.s.connect(str(path)); self.f=self.s.makefile("rb")
        if "QMP" not in json.loads(self.f.readline()): raise ValueError("missing QMP greeting")
        self.call("qmp_capabilities")
    def call(self,name,args=None):
        self.s.sendall((json.dumps({"execute":name,"arguments":args or {}})+"\n").encode())
        for _ in range(64):
            msg=json.loads(self.f.readline())
            if "error" in msg: raise ValueError(str(msg["error"]))
            if "return" in msg: return msg["return"]
        raise ValueError("missing QMP response")
    def close(self):
        self.f.close(); self.s.close()

def qualify(out,qemu,code,variables,*,display_service=False,keyboard=False,keyboard_irq=False,input_client=False,pointer=False):
    out=out.resolve()
    if out.exists() or not out.is_relative_to(NATIVE/"out"): raise ValueError("fresh native/out required")
    out.mkdir(parents=True)
    destination=out/"display"
    if pointer and (keyboard or keyboard_irq or input_client or display_service): raise ValueError("mixed pointer profiles")
    if keyboard_irq and keyboard: raise ValueError("mixed keyboard profiles")
    if input_client and (keyboard or keyboard_irq or display_service): raise ValueError("mixed input profiles")
    keyboard=keyboard or keyboard_irq or input_client
    if keyboard and display_service: raise ValueError("mixed display profiles")
    build(destination,"r04-pointer" if pointer else "r04-input-client" if input_client else "r04-keyboard-irq" if keyboard_irq else "r04-keyboard" if keyboard else "r04-display-service" if display_service else "r04-framebuffer",reproducible=True,require_clean=True)
    manifest=verify_artifacts(destination)
    evidence=out/"display-run"; evidence.mkdir()
    nonce=secrets.token_hex(16)
    binary=Path(shutil.which(qemu) or qemu).resolve()
    shutil.copyfile(variables,evidence/"OVMF_VARS.fd")
    serial=evidence/"serial.log"; screen=evidence/"screen.ppm"
    with tempfile.TemporaryDirectory(prefix="phi-screen-") as temp:
        qmp=Path(temp)/"qmp.sock"
        command=[str(binary),"-machine","pc-q35-8.2,accel=tcg","-cpu","qemu64","-smp","1","-m","128M",
                 "-nodefaults","-display","none","-monitor","none","-nic","none","-no-reboot",
                 "-device","VGA,addr=0x4,vgamem_mb=16","-qmp",f"unix:{qmp},server=on,wait=off",
                 "-drive",f"if=pflash,format=raw,unit=0,readonly=on,file={code.resolve()}",
                 "-drive",f"if=pflash,format=raw,unit=1,file={evidence/'OVMF_VARS.fd'}",
                 "-drive",f"if=none,id=boot,format=raw,readonly=on,file={destination/'phikernel.img'}",
                 "-device","virtio-blk-pci,drive=boot","-device","isa-debug-exit,iobase=0xf4,iosize=0x04",
                 "-fw_cfg",f"name=opt/phikernel/nonce,string={nonce}","-serial",f"file:{serial}"]
        data=Path(os.environ.get("QEMU_DATA_DIR","/usr/share/qemu"))
        if data.is_dir(): command += ["-L",str(data.resolve())]
        record={"schema":"phikernel.native.framebuffer.v1","status":"FAIL","build":manifest,"nonce":nonce,
                "command":command,"qemu_version":subprocess.check_output([str(binary),"--version"],text=True).strip(),
                "qemu_sha256":digest(binary),"firmware_code_sha256":digest(code),"firmware_vars_template_sha256":digest(variables),
                "qemu_data_files":{p.name:digest(p) for p in sorted(data.glob("*")) if p.is_file()},
                "hardware_qualified":False,"release_qualified":False,"desktop_qualified":False,"authority":"NONE"}
        with (evidence/"qemu.stdout").open("wb") as stdout,(evidence/"qemu.stderr").open("wb") as stderr:
            proc=subprocess.Popen(command,stdout=stdout,stderr=stderr)
            client=None
            try:
                def await_event(name,count=1):
                    deadline=time.monotonic()+45
                    while time.monotonic()<deadline and proc.poll() is None:
                        if serial.exists():
                            lines=[line for line in serial.read_text(errors="replace").splitlines() if line.startswith("PHI ") and line.endswith("}")]
                            matched=[json.loads(line[4:]) for line in lines if f'"event":"{name}"' in line]
                            if len(matched)>=count: return matched[-1]
                            if any('"event":"panic"' in line for line in lines): raise ValueError("guest panic")
                        time.sleep(.01)
                    raise ValueError("no live "+name+" witness")
                digits=None
                pointer_state=None
                if pointer:
                    from pointer_verify import host_steps,apply_step
                    initial=await_event("pointer_ready")
                    client=Qmp(qmp); client.call("stop")
                    pointer_state={k:initial[k] for k in ("x","y","down","clicks")}
                    before=evidence/"before.ppm"; client.call("screendump",{"filename":str(before)})
                    verify_screen(before.read_bytes(),initial,nonce,pointer=pointer_state)
                    record["before_screen_sha256"]=digest(before); record["pointer_steps"]=host_steps(); record["host_input"]=[];record["pointer_screens"]=[]
                    for index,step in enumerate(record["pointer_steps"]):
                        client.call("cont")
                        from pointer_verify import qmp_events
                        sent=qmp_events(step);client.call("input-send-event",{"events":sent});record["host_input"].append(sent)
                        observed=await_event("pointer_event",index+1)
                        pointer_state=apply_step(pointer_state,step,initial["width"],initial["height"])
                        if observed["index"]!=index or any(observed[k]!=value for k,value in pointer_state.items()): raise ValueError("live pointer mismatch")
                        client.call("stop")
                        captured=evidence/f"pointer-{index}.ppm";client.call("screendump",{"filename":str(captured)})
                        verify_screen(captured.read_bytes(),initial,nonce,pointer=pointer_state)
                        record["pointer_screens"].append({"index":index,"sha256":digest(captured)})
                    client.call("cont")
                if keyboard:
                    initial=await_event("keyboard_ready")
                    client=Qmp(qmp); client.call("stop")
                    before=evidence/"before.ppm"; client.call("screendump",{"filename":str(before)})
                    verify_screen(before.read_bytes(),initial,nonce)
                    digits="".join(str(secrets.randbelow(10)) for _ in range(6))
                    record["input_challenge"]=digits; record["before_screen_sha256"]=digest(before); record["host_input"]=[]
                    client.call("cont")
                    for index,key in enumerate(digits):
                        if input_client: await_event("input_wait",index+1)
                        for down in (True,False):
                            event={"type":"key","data":{"down":down,"key":{"type":"qcode","data":key}}}
                            client.call("input-send-event",{"events":[event]})
                            record["host_input"].append(event)
                        observed=await_event("keyboard_event",index+1)
                        if observed["digit"]!=int(key) or observed["index"]!=index: raise ValueError("live key mismatch")
                await_event("framebuffer_ready")
                if client is None: client=Qmp(qmp)
                client.call("stop")
                client.call("screendump",{"filename":str(screen)})
                client.call("quit"); code_result=proc.wait(timeout=5)
                raw=serial.read_text(errors="replace")
                events=verify_transcript(raw,manifest,nonce,code_result,False)
                if keyboard:
                    from keyboard_verify import verify_keyboard
                    if input_client:
                        from input_verify import verify_input
                        verify_input(events,digits,record["host_input"])
                    elif keyboard_irq:
                        from keyboard_verify import verify_keyboard_irq
                        verify_keyboard_irq(events[-23:],digits,record["host_input"])
                    else:
                        verify_keyboard(events[-9:], digits, record["host_input"])
                if pointer:
                    from pointer_verify import verify_pointer
                    verify_pointer(events[-8:],record["pointer_steps"],record["host_input"])
                verify_screen(screen.read_bytes(),events[-1],nonce,display_service=display_service,digits=digits,pointer=pointer_state)
                verify_artifacts(destination)
                record.update(status="EMULATION_VERIFIED",returncode=code_result,events=events,screen_sha256=digest(screen),serial_sha256=digest(serial))
            except Exception as exc:
                record["failure"]=str(exc)
                raise
            finally:
                if client: client.close()
                if proc.poll() is None: proc.kill(); proc.wait(timeout=5)
                (evidence/"execution.json").write_text(json.dumps(record,indent=2)+"\n")
    return record

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out",type=Path,required=True)
    p.add_argument("--qemu",default="qemu-system-x86_64")
    p.add_argument("--ovmf-code",type=Path,required=True)
    p.add_argument("--ovmf-vars",type=Path,required=True)
    p.add_argument("--display-service",action="store_true")
    p.add_argument("--keyboard",action="store_true")
    p.add_argument("--keyboard-irq",action="store_true")
    p.add_argument("--input-client",action="store_true")
    p.add_argument("--pointer",action="store_true")
    a=p.parse_args()
    print(qualify(a.out,a.qemu,a.ovmf_code,a.ovmf_vars,display_service=a.display_service,keyboard=a.keyboard,keyboard_irq=a.keyboard_irq,input_client=a.input_client,pointer=a.pointer)["status"])
