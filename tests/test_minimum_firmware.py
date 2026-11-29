import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from catalog import releases
from custom_image import validate
class MinimumFirmwareTests(unittest.TestCase):
 def test_catalog(self):
  html=''.join(f'<a href="{v}/">{v}</a>' for v in ["23.05.6","24.10.8","25.12.6"])
  self.assertEqual(releases(html,10),["25.12.6","24.10.8"])
 def test_runner(self):
  for v in ("23.05.6","22.03.7"):
   with self.assertRaises(ValueError):validate("openwrt",v,"x86/64","generic","")
  self.assertTrue(validate("openwrt","24.10.8","x86/64","generic","")[0].endswith("/24.10.8/targets/x86/64/"))
if __name__=="__main__":unittest.main()
