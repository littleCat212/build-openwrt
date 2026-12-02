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

    def test_open_and_sae(self):
        s=validate_settings({"hotspots":json.dumps([{**ROW,"encryption":"none","enabled":"0","hidden":"1"}])})
        validate_build_credentials(s)
        with tempfile.TemporaryDirectory() as tmp:
            text=overlay_customization(Path(tmp),s).read_text()
            for frag in ("wireless.rustwrt_h1.encryption=none","wireless.rustwrt_h1.disabled=1","wireless.rustwrt_h1.hidden=1"):
                self.assertIn(frag,text)
            self.assertNotIn("wireless.rustwrt_h1.key=",text)
        s=validate_settings({"hotspots":json.dumps([{**ROW,"encryption":"sae"}]),"hotspotKeys":json.dumps({"h1":"fixture-passphrase"})})
        validate_build_credentials(s)
        with self.assertRaises(ValueError):validate_feature_packages(s,{"wpad-mini"})
        validate_feature_packages(s,{"wpad-basic-mbedtls"})

    def test_sae_management_frame_protection(self):
        for mode,pmf in (("sae","2"),("sae-mixed","1")):
            s=validate_settings({"hotspots":json.dumps([{**ROW,"encryption":mode}]),"hotspotKeys":json.dumps({"h1":"fixture-passphrase"})})
            with tempfile.TemporaryDirectory() as tmp:
                text=overlay_customization(Path(tmp),s).read_text()
                self.assertIn("wireless.rustwrt_h1.ieee80211w="+pmf,text)

    def test_selected_lan_uses_a_guarded_bridge(self):
        lan={"role":"lan","port":"eth2","proto":"static","ip":"192.168.20.1","prefix":"24","dhcp":"1"}
        wan={"role":"wan","port":"eth3","proto":"dhcp","metric":"100"}
        row={**ROW,"network":"eth2","encryption":"none"}
        raw={"lanIp":"192.168.2.1","lanPrefix":"24","additionalNetworks":json.dumps([lan,wan]),"hotspots":json.dumps([row])}
        settings=validate_settings(raw)
        self.assertEqual(json.loads(settings["hotspots"]),[row])
        for network in ("eth0","eth3","eth4"):
            with self.assertRaisesRegex(ValueError,"existing LAN"):
                validate_settings({**raw,"hotspots":json.dumps([{**row,"network":network}])})
        with self.assertRaisesRegex(ValueError,"distinct Ethernet ports"):
            validate_settings({**raw,"additionalNetworks":json.dumps([lan,{**wan,"port":"eth2"}])})
        with self.assertRaisesRegex(ValueError,"Main AP"):
            validate_settings({**raw,"wifiSsid":"Fixture","wifiLayout":"split","hotspots":json.dumps([{**row,"ssid":"Fixture-5G"}])})
        with self.assertRaisesRegex(ValueError,"another hotspot"):
            validate_settings({**raw,"hotspots":json.dumps([row,{**row,"id":"h2"}])})
        with tempfile.TemporaryDirectory() as tmp:
            path=overlay_customization(Path(tmp),settings)
            text=path.read_text()
            for fragment in ("network.rwlan2_bridge.type=bridge","network.rwlan2_bridge.ports=eth2","network.rwlan2.device=br-rwlan2","network.rwwan3.device=eth3","! -e /sys/class/net/br-rwlan2","wireless.rustwrt_h1.network=rwlan2"):
                self.assertIn(fragment,text)
            self.assertLess(text.index("network.rwlan2_bridge.type=bridge"),text.index("wireless.rustwrt_h1.network=rwlan2"))
            self.assertIn('uci -q get network.rwlan2.device || true',text)
            if shutil.which("sh"):subprocess.run(["sh","-n",str(path)],check=True)
