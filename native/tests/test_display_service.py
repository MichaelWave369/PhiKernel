import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from display_verify import verify_commands
from framebuffer_suite import rgb,verify_screen
class DisplayServiceTests(unittest.TestCase):
    def test_exact_command_and_fault_receipts(self):
        layout=dict(seq=20,base=0x80000000,width=640,height=480,stride=640,bytes=16*1024*1024,pixel_format=1,readback=True,owned_cr3=True,firmware_services_available=False)
        admit=[dict(seq=i,pid=200+i,root=4096*(i+1),pages=8,draw_granted=bool(i),raw_framebuffer_granted=False) for i in range(2)]
        calls=[dict(seq=s,pid=pid,root=4096*(pid-199),op=op,result=result) for s,pid,op,result in [(2,200,0x360,-13),(5,201,0x360,-14),(6,201,0x360,-22),(8,201,0x360,0),(9,201,0x361,0),(10,201,0x360,-13),(11,201,0x362,0)]]
        fault=dict(seq=3,pid=200,root=4096,vector=14,error=7,address=layout["base"],cs=27)
        finish=[dict(seq=s,pid=200+i,root=4096*(i+1),pages_reclaimed=8,owner_pages=0,faulted=i==0) for i,s in enumerate((4,12))]
        rect=dict(seq=7,pid=201,x=160,y=192,width=96,height=36,color=0xe8ad55,readback=True)
        complete=dict(seq=13,baseline_frames=20,final_frames=20,live_caps=0,draws=1,ticks=1)
        verify_commands(admit,calls,fault,finish,rect,complete,layout)
        for k,v in (("error",5),("cs",8),("root",8192)):
            with self.assertRaises(ValueError): verify_commands(admit,calls,dict(fault,**{k:v}),finish,rect,complete,layout)
        with self.assertRaises(ValueError): verify_commands(admit,calls[:-1],fault,finish,rect,complete,layout)
        with self.assertRaises(ValueError): verify_commands(admit,calls,fault,finish,dict(rect,readback=False),complete,layout)
        with self.assertRaises(ValueError): verify_commands(admit,calls,fault,finish,rect,dict(complete,live_caps=1),layout)
        nonce="0123456789abcdef"*2
        raw=b"P6\n640 480\n255\n"+b"".join((0xe8ad55 if 160<=x<256 and 192<=y<228 else rgb(x,y,640,480,nonce)).to_bytes(3,"big") for y in range(480) for x in range(640))
        verify_screen(raw,layout,nonce,display_service=True)
        with self.assertRaises(ValueError):verify_screen(raw,layout,nonce)
