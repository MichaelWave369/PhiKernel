import sys
from pathlib import Path
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from input_verify import verify_input
class InputClientTests(unittest.TestCase):
    def test_missing_or_extra_delivery_rejected(self):
        with self.assertRaises(ValueError):verify_input([])
        with self.assertRaises(ValueError):verify_input([{"event":"boot"}]*14+[{"event":"input_deliver"}])
