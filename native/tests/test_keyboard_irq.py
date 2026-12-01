import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from keyboard_verify import verify_keyboard_irq

class KeyboardIrqTests(unittest.TestCase):
    def test_exact_irq_witness(self):
        l=dict(base=0x80000000,width=640,height=480,stride=640,bytes=16*1024*1024,pixel_format=1,readback=True,owned_cr3=True,firmware_services_available=False)
        route=dict(event="keyboard_irq_route",gsi=1,vector=49,destination=0,pins=24,edge=True,active_high=True,pic_masked=True)
        ready=dict(l,event="keyboard_ready",translated_set=1,polling=False,tick=9)
        events=[route,ready]
        for i in range(6):
            for j,scan in enumerate((i+2,i+130)):
                events.append(dict(event="keyboard_irq_byte",index=i*2+j,vector=49,scan=scan,status=1,isr=True,eoi_clear=True))
            events.append(dict(event="keyboard_event",index=i,make=i+2,**{"break":i+130},digit=i+1,tick=10+i))
        events.extend([dict(event="keyboard_irq_retired",vector=49,received=12,consumed=12,masked=True,pending=False,in_service=False,controller_irq_disabled=True),
                       dict(event="keyboard_complete",count=6,elapsed_ticks=8,controller_disabled=True),dict(l,event="framebuffer_ready")])
        host=[{"type":"key","data":{"down":down,"key":{"type":"qcode","data":key}}} for key in "123456" for down in (True,False)]
        self.assertEqual(verify_keyboard_irq(events,"123456",host),"123456")
        for index,key,value in [(0,"gsi",2),(1,"polling",True),(2,"scan",9),(2,"status",0),(2,"isr",False),(3,"eoi_clear",False),(-3,"pending",True),(-3,"consumed",11)]:
            bad=list(events);bad[index]=dict(bad[index],**{key:value})
            with self.assertRaises(ValueError):verify_keyboard_irq(bad,"123456",host)
        with self.assertRaises(ValueError):verify_keyboard_irq(events[:-1])
