import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from framebuffer_suite import validate_layout, verify_screen, rgb

class FramebufferTests(unittest.TestCase):
    def test_layout_and_screen_negative_witnesses(self):
        e=dict(base=0x80000000,width=640,height=480,stride=640,bytes=16*1024*1024,pixel_format=1,
               readback=True,owned_cr3=True,firmware_services_available=False)
        validate_layout(e)
        nonce="0123456789abcdef"*2
        raw=b"P6\n640 480\n255\n"+b"".join(rgb(x,y,640,480,nonce).to_bytes(3,"big") for y in range(480) for x in range(640))
        verify_screen(raw,e,nonce)
        for bad in (raw[:-1],raw[:30]+bytes([raw[30]^1])+raw[31:]):
            with self.assertRaises(ValueError): verify_screen(bad,e,nonce)
        with self.assertRaises(ValueError): verify_screen(raw,e,"f"*32)
        for k,value in (("base",0x100000),("stride",639),("pixel_format",2),("bytes",1),("owned_cr3",False),("firmware_services_available",True)):
            with self.assertRaises(ValueError): validate_layout(dict(e,**{k:value}))
