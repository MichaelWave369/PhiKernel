import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from keyboard_verify import verify_keyboard,input_pixel
class KeyboardTests(unittest.TestCase):
    def test_scan_pairs_and_challenge(self):
        l=dict(base=0x80000000,width=640,height=480,stride=640,bytes=16*1024*1024,pixel_format=1,readback=True,owned_cr3=True,firmware_services_available=False)
        start=dict(l,event="keyboard_ready",translated_set=1,polling=True,tick=9)
        keys=[dict(event="keyboard_event",index=i,make=i+2,**{"break":i+130},digit=i+1,tick=10+i) for i in range(6)]
        end=dict(event="keyboard_complete",count=6,elapsed_ticks=8,controller_disabled=True)
        final=dict(l,event="framebuffer_ready")
        rows=[start,*keys,end,final]
        host=[{"type":"key","data":{"down":down,"key":{"type":"qcode","data":key}}} for key in "123456" for down in (True,False)]
        self.assertEqual(verify_keyboard(rows,"123456",host),"123456")
        for bad in (dict(keys[0],digit=9),dict(keys[0],tick=2057),dict(keys[0],**{"break":0}),dict(keys[0],index=2)):
            with self.assertRaises(ValueError):verify_keyboard([start,bad,*keys[1:],end,final],"123456",host)
        with self.assertRaises(ValueError):verify_keyboard(rows,"654321",host)
        with self.assertRaises(ValueError):verify_keyboard(rows,"123456",host[:-1])
        with self.assertRaises(ValueError):verify_keyboard([start,*keys,dict(end,controller_disabled=False),final])
        self.assertNotEqual(input_pixel(160,192,"000000",0),input_pixel(160,192,"111111",0))
        self.assertEqual(input_pixel(184,192,"123456",0x123456),0x123456)
