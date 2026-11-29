import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from custom_image import validate_kernel_pin
from customization import validate_settings
class KernelPinTests(unittest.TestCase):
    def test_native_kernel_pin(self):
        s=validate_settings({"nativeKernel":"6.12.118"})
        validate_kernel_pin(s,{"linux_kernel":{"version":"6.12.118"}})
        validate_kernel_pin({}, {})
        for meta in ({},{"linux_kernel":{"version":"6.12.119"}}):
            with self.assertRaises(ValueError):validate_kernel_pin(s,meta)
        for v in ("6.12;id","../kernel","6.12","6.12.118-foo"):
            with self.assertRaises(ValueError):validate_settings({"nativeKernel":v})
