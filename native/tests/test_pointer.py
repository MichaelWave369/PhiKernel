import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from pointer_verify import decode,apply_step,verify_pointer,pointer_pixel,qmp_events
class PointerTests(unittest.TestCase):
    def test_packets_and_bounds(self):
        self.assertEqual(decode(0x38,250,249),(-6,7,False))
        for raw in ((0,1,1),(0x48,0,0),(0x0a,0,0),(0x18,0,0),(8,128,0)):
            with self.assertRaises(ValueError):decode(*raw)
        p=dict(x=8,y=56,down=False,clicks=0)
        self.assertEqual(apply_step(p,dict(dx=-10,dy=-10,down=True),640,480),dict(x=8,y=56,down=True,clicks=0))
    def test_transcript_and_visual_state(self):
        l=dict(base=0x80000000,width=640,height=480,stride=640,bytes=16*1024*1024,pixel_format=1,readback=True,owned_cr3=True,firmware_services_available=False)
        p=dict(x=320,y=240,down=False,clicks=0)
        rows=[dict(l,event="pointer_ready",device_id=0,polling=True,tick=9,**p)]
        steps=[dict(dx=12,dy=-10,down=None),dict(dx=-8,dy=12,down=None),dict(dx=0,dy=0,down=True),dict(dx=14,dy=8,down=None),dict(dx=0,dy=0,down=False)]
        for i,s in enumerate(steps):
            p=apply_step(p,s,640,480);dx=s["dx"];dy=s["dy"]
            flags=8|int(p["down"])|(16 if dx<0 else 0)|(32 if dy>0 else 0)
            rows.append(dict(event="pointer_event",index=i,flags=flags,raw_x=dx&255,raw_y=(-dy)&255,dx=dx,dy=dy,tick=10+i,readback=True,**p))
        rows.extend([dict(event="pointer_complete",count=5,elapsed_ticks=8,controller_disabled=True,clicks=1),dict(l,event="framebuffer_ready")])
        host=[qmp_events(s) for s in steps]
        self.assertEqual(verify_pointer(rows,steps,host),p)
        for idx,key,val in [(1,"dx",1),(2,"flags",0),(3,"down",False),(4,"x",0),(-2,"clicks",0)]:
            bad=list(rows);bad[idx]=dict(bad[idx],**{key:val})
            with self.assertRaises(ValueError):verify_pointer(bad,steps,host)
        with self.assertRaises(ValueError):verify_pointer(rows,steps,host[:-1])
        self.assertEqual(pointer_pixel(p["x"],p["y"],p,0),0xffffff)
        self.assertEqual(pointer_pixel(150,20,p,0),0x36bca0)
        self.assertEqual(pointer_pixel(p["x"]+5,p["y"]+5,p,123),123)
