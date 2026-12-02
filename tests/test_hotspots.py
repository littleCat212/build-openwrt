import json,sys,tempfile,unittest,shutil,subprocess
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from customization import validate_settings,validate_build_credentials,validate_feature_packages,overlay_customization
ROW={"id":"h1","radio":"radio0","ssid":"Fixture hotspot","isolate":"1"}
RAW={"hotspots":json.dumps([ROW])}
class Hotspots(unittest.TestCase):
    def test_overlay_and_credentials(self):
        with self.assertRaises(ValueError):validate_build_credentials(validate_settings(RAW))
        s=validate_settings({**RAW,"hotspotKeys":json.dumps({"h1":"a"*64})})
        validate_build_credentials(s);validate_feature_packages(s,{"wpad-basic-mbedtls"})
        with tempfile.TemporaryDirectory() as tmp:
            path=overlay_customization(Path(tmp),s);text=path.read_text()
            for fragment in ("wireless.rustwrt_h1.mode=ap","wireless.rustwrt_h1.network=lan","wireless.rustwrt_h1.encryption=psk2","wireless.rustwrt_h1.isolate=1","2g|5g","uci -q revert wireless"):
                self.assertIn(fragment,text)
            self.assertEqual(path.stat().st_mode&0o777,0o700)
            if shutil.which("sh"):subprocess.run(["sh","-n",str(path)],check=True)
    def test_rejections(self):
        for changes in ({"wifiSsid":"Fixture hotspot"},{"hotspotKeys":json.dumps({"h2":"a"*64})},{"hotspots":json.dumps([{**ROW,"radio":"../bad"}])}):
            with self.assertRaises(ValueError):validate_settings({**RAW,**changes})
