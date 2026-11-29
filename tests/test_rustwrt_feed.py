import sys,unittest,tempfile
from unittest.mock import patch
import gzip
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from rustwrt_feed import read_config,feed_spec,configure
class FeedTests(unittest.TestCase):
    def test_pinned_key(self):
        self.assertEqual(read_config()["opkgFingerprint"],"211fa3ea26e7b95a")
    def test_ipk(self):
        s=feed_spec("openwrt","24.10.8","aarch64_cortex-a53","src/gz openwrt_base https://downloads.openwrt.org/example")
        self.assertEqual(s["entry"],"src/gz rustwrt https://rustwrt.pages.dev/releases/24.10/packages/aarch64_cortex-a53/rustwrt")
        self.assertEqual(s["keyDir"],"etc/opkg/keys")
    def test_apk(self):
        s=feed_spec("openwrt","25.12.6","x86_64","https://downloads.openwrt.org/example/packages.adb")
        self.assertEqual(s["entry"],"https://rustwrt.pages.dev/releases/25.12/packages/x86_64/rustwrt/packages.adb")
        self.assertEqual(s["repoPath"],"etc/apk/repositories.d/customfeeds.list")
    def test_fork_series_feed_and_invalid_format(self):
        self.assertEqual(feed_spec("immortalwrt","25.12.2","x86_64","https://downloads.immortalwrt.org/example/packages.adb")["root"],"https://rustwrt.pages.dev/releases/25.12/packages/x86_64/rustwrt/")
        self.assertIsNone(feed_spec("xwrt","25.12.2","x86_64",""))
        with self.assertRaises(ValueError):feed_spec("openwrt","25.12.6","x86_64","")
        with self.assertRaises(ValueError):feed_spec("openwrt","25.12.6","../bad","src/gz x y")
        with self.assertRaises(ValueError):feed_spec("openwrt","23.05.6","x86_64","src/gz x y")

    def test_thirdparty_feed_specs(self):
        s=feed_spec("openwrt","24.10.8","x86_64","src/gz openwrt_base https://example.org", "thirdparty")
        self.assertEqual(s["entry"],"src/gz rustwrt_thirdparty https://rustwrt.pages.dev/releases/24.10/packages/x86_64/thirdparty")
        a=feed_spec("immortalwrt","25.12.2","x86_64","https://example.org/packages.adb", "thirdparty")
        self.assertTrue(a["entry"].endswith("/thirdparty/packages.adb"))
        self.assertEqual(a["key"],read_config()["apkPublicKey"])
        with self.assertRaises(ValueError):feed_spec("openwrt","24.10.8","x86_64","src/gz x y","invalid")

    def test_both_verified_repositories_are_preserved(self):
        for fmt,repo,tool in [("ipk","src/gz base https://example.org","usign"),("apk","https://example.org/packages.adb","apk")]:
            with self.subTest(fmt=fmt),tempfile.TemporaryDirectory() as tmp:
                base=Path(tmp);folder=base/"builder";folder.mkdir();overlay=base/"files"
                (folder/"repositories.conf").write_text(repo+"\n")
                binary=folder/"staging_dir/host/bin"/tool;binary.parent.mkdir(parents=True);binary.touch()
                def fetch(url,*args):return gzip.compress(b"Package: demo\n") if url.endswith("Packages.gz") else b"signed"
                with patch("rustwrt_feed.fetch_index",side_effect=fetch),patch("rustwrt_feed.subprocess.run") as run:
                    a=configure(folder,overlay,"openwrt","25.12.6","x86_64");b=configure(folder,overlay,"openwrt","25.12.6","x86_64","thirdparty")
                    self.assertEqual(run.call_count,2)
                    self.assertTrue(b["url"].endswith("/thirdparty/"))
                    self.assertIn("/releases/25.12/packages/",b["url"])
                    spec=feed_spec("openwrt","25.12.6","x86_64",repo)
                    self.assertIn("/rustwrt",(overlay/spec["repoPath"]).read_text())
                    self.assertIn("/thirdparty",(overlay/spec["repoPath"]).read_text())
                    self.assertIn("/rustwrt",(folder/"repositories.conf").read_text())
                    self.assertIn("/thirdparty",(folder/"repositories.conf").read_text())

    def test_kwrt_native_ipk(self):
        s=feed_spec("kwrt","25.12","x86_64","src/gz kwrt_base https://example.org")
        self.assertEqual(s["root"],"https://rustwrt.pages.dev/releases/25.12/packages/x86_64/rustwrt/")
        self.assertEqual(s["format"],"ipk")
        with self.assertRaises(ValueError):feed_spec("kwrt","25.12","x86_64","https://example.org/packages.adb")
        with self.assertRaises(ValueError):feed_spec("kwrt","25.12","x86_64","src/gz kwrt_base https://example.org","thirdparty")

    def test_kwrt_server_local_repositories(self):
        from rustwrt_feed import normalize_kwrt_repositories
        raw="src kwrt_core file://www/wwwroot/dl.openwrt.ai/releases/25.12/targets/x86/64/6.12.118\nsrc kwrt_base file://www/wwwroot/dl.openwrt.ai/releases/25.12/packages/x86_64/base\nsrc imagebuilder file:packages\n"
        text=normalize_kwrt_repositories(raw,"25.12","x86_64")
        self.assertIn("src kwrt_core https://dl.openwrt.ai/releases/25.12/targets/x86/64/6.12.118",text)
        self.assertIn("src kwrt_base https://dl.openwrt.ai/releases/25.12/packages/x86_64/base",text)
        self.assertIn("src imagebuilder file:packages",text)
        self.assertEqual(feed_spec("kwrt","25.12","x86_64",text)["format"],"ipk")
        for bad in [raw.replace("x86_64/base","../base"),raw.replace("25.12/packages","24.10/packages"),raw.replace("x86_64/base","aarch64_generic/base")]:
            with self.assertRaises(ValueError):normalize_kwrt_repositories(bad,"25.12","x86_64")
