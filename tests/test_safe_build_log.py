import pathlib,sys,unittest,json,tempfile
from unittest.mock import patch
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"tools"))
from safe_build_log import SafeBuildLog,append_event
class SafeLogTests(unittest.TestCase):
 def test_empty_and_detailed(self):
  s=SafeBuildLog(["private-token","private-version"])
  self.assertEqual(s.seq,0)
  s.feed(b"some secret URL https://private.example/\n")
  self.assertEqual(s.events,[])
  s.feed(b"RUSTWRT_PHASE:source\nRUSTWRT_EVENT:download\nRUSTWRT_METRIC:fetch:1048576:2097152:524288\nRUSTWRT_EVENT:extract\nRUSTWRT_PHASE:packages\nRUSTWRT_LOG_PACKAGE:busybox\nRUSTWRT_LOG_PACKAGE:private-token\nRUSTWRT_METRIC:resolved:42:0:0\nRUSTWRT_PHASE:image\n")
  s.feed(b"(1/42) Installing busybox (1.37.0-r3)\nInstalling busybox (private-version) to root...\nConfiguring busybox.\nInstalling private-token (1)\nCreating ext4 filesystem\nCreating partition table\nNo space left on device: /private/path\n")
  events=[e[1:] for e in s.events]
  self.assertIn(["install","busybox","1.37.0-r3",1,42],events)
  self.assertIn(["install","busybox","",0,0],events)
  self.assertIn(["configure","busybox"],events)
  self.assertIn(["fetch",1048576,2097152,524288],events)
  self.assertIn(["resolved",42,0,0],events)
  self.assertIn(["filesystem_ext4"],events)
  self.assertIn(["partition"],events)
  self.assertIn(["warn_storage"],events)
  self.assertNotIn("private",json.dumps(s.snapshot()))
 def test_chunks_and_invalid(self):
  s=SafeBuildLog();s.feed(b"RUSTWRT_PHA");s.feed(b"SE:image\n"+b"x"*9000);s.feed(b"RUSTWRT_PHASE:verified\nRUSTWRT_METRIC:fetch:10:5:1\nRUSTWRT_PHASE:export\n")
  self.assertEqual([e[1] for e in s.events],["image","export"])
 def test_bound(self):
  s=SafeBuildLog();s.feed(b"RUSTWRT_PHASE:source\nRUSTWRT_PHASE:image\n"*500)
  self.assertEqual(len(s.events),1000);self.assertEqual(s.seq,1000)
  for _ in range(2048):append_event(s.data,100,"install","a"*96,"b"*96,0,0)
  self.assertLessEqual(len(json.dumps(s.data,separators=(",",":"))),245760)
  self.assertEqual(s.seq,3048)
 def test_opkg_apk_and_manifest_progress(self):
  s=SafeBuildLog(["secret-token"])
  s.feed(b"RUSTWRT_PHASE:packages\nRUSTWRT_LOG_PACKAGE:busybox\nRUSTWRT_RESOLVED:busybox 1.37.0-r3\nDownloading https://private.example/feed/busybox_1.37.0-r3_x86_64.ipk\n  Installing busybox (1.37.0-r3) to root...\nUnknown package 'busybox'.\nRUSTWRT_PHASE:image\n (1/42) Installing busybox (1.37.0-r3)\nFinalizing root filesystem...\nBuilding images...\n")
  events=[e[1:] for e in s.events]
  for e in [["resolved_pkg","busybox","1.37.0-r3"],["pkg_fetch","busybox"],["install","busybox","1.37.0-r3",0,0],["pkg_missing","busybox"],["install","busybox","1.37.0-r3",1,42],["rootfs_finalize"],["image_assemble"]]:self.assertIn(e,events)
  self.assertNotIn("private.example",json.dumps(s.snapshot()))
 def test_cli_never_emits_credential_masks_outside_github_actions(self):
  import os
  import subprocess

  credential="fixture-credential-not-for-logs"
  settings={"wifiEnabled":"1","wifiEncryption":"sae","wifiSsid":"Fixture","wifiPassphrase":credential}
  root=pathlib.Path(__file__).resolve().parents[1]
  env={**os.environ,"GITHUB_ACTIONS":"false","FW_SOURCE":"invalid-audit-fixture","FW_SETTINGS":json.dumps(settings)}
  result=subprocess.run([sys.executable,"tools/custom_image.py","--dry-run","--output","unused"],cwd=root,env=env,capture_output=True,text=True,timeout=20)
  self.assertNotEqual(result.returncode,0)
  self.assertIn("Invalid build target",result.stderr)
  self.assertNotIn(credential,result.stdout+result.stderr)
if __name__=="__main__":unittest.main()
