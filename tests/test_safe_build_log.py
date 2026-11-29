import pathlib,sys,unittest
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"tools"))
from safe_build_log import SafeBuildLog
class SafeLogTests(unittest.TestCase):
 def test_no_raw_data(self):
  s=SafeBuildLog(["password-private"])
  s.feed(b"repo=https://github.com/secret/project\n::add-mask::private-token\nRUSTWRT_PHASE:source\nRUSTWRT_PHASE:verified\nRUSTWRT_PHASE:secret\nRUSTWRT_PHASE:packages\nRUSTWRT_LOG_PACKAGE:password-private\nRUSTWRT_LOG_PACKAGE:luci-base\nRUSTWRT_LOG_PACKAGE:busybox\nRUSTWRT_PHASE:image\n")
  s.feed(b"Installing password-private (1)\n"*25)
  s.feed(b"(1/50) Installing busybox (1.37.0-r3)\nInstalling luci-base (27.1~abc) to root...\nConfiguring luci-base.\nInstalling private-token (1)\nInstalling https://github.com/private (1)\nRUSTWRT_LOG_PACKAGE:unapproved\nInstalling unapproved (1)\n")
  self.assertEqual(s.events,["prepare","source","verified","packages","image","package_batch","install:busybox","install:luci-base","configure:luci-base"])
  self.assertEqual(s.snapshot()["seq"],len(s.events))
 def test_chunk_boundaries_and_overlong_lines(self):
  s=SafeBuildLog()
  s.feed(b"RUSTWRT_PHA");s.feed(b"SE:image\n"+b"x"*9000);s.feed(b"RUSTWRT_PHASE:verified\nRUSTWRT_PHASE:export\n")
  self.assertEqual(s.events,["prepare","image","export"])
 def test_bound(self):
  s=SafeBuildLog();s.feed(b"RUSTWRT_PHASE:source\nRUSTWRT_PHASE:image\n"*500)
  self.assertEqual(len(s.events),512);self.assertEqual(s.snapshot()["seq"],1001)
  self.assertEqual(s.events[-1],"image")
if __name__=="__main__":unittest.main()
