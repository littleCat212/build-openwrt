import json,sys,tempfile,unittest,shutil,subprocess
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from customization import validate_settings,validate_target_settings,validate_feature_packages,overlay_customization
LAN={"role":"lan","port":"eth2","proto":"static","ip":"192.168.20.1","prefix":"24","dhcp":"1"}
WAN={"role":"wan","port":"eth3","proto":"static","ip":"192.168.99.2","prefix":"24","gateway":"192.168.99.1","metric":"100"}
def settings(rows):return {"networkRole":"router","lanIp":"192.168.2.1","lanPrefix":"24","additionalNetworks":json.dumps(rows)}
class AdditionalNetworks(unittest.TestCase):
    def test_overlay(self):
        s=validate_target_settings(validate_settings(settings([LAN,WAN])),"kwrt","x86/64")
        validate_feature_packages(s,{"firewall4","dnsmasq"})
        with tempfile.TemporaryDirectory() as tmp:
            path=overlay_customization(Path(tmp),s);script=path.read_text()
            for fragment in ("network.rwlan2.device=eth2","network.rwwan3.device=eth3","network.rwwan3.metric=100","dhcp.rwlan2.interface=rwlan2","/sys/class/net/eth2/master","uci -q revert network","firewall.$wan_zone.network=rwwan3"):
                self.assertIn(fragment,script)
            if shutil.which("sh"):subprocess.run(["sh","-n",str(path)],check=True)
        with self.assertRaises(ValueError):validate_target_settings(s,"openwrt","mediatek/filogic")
        with self.assertRaises(ValueError):validate_feature_packages(s,{"firewall4"})
    def test_invalid(self):
        for rows in ([LAN,{**WAN,"port":"eth2"}],[{**LAN,"ip":"192.168.2.1"}],[{**LAN,"port":"eth0"}],[LAN,{**WAN,"ip":"192.168.20.2","gateway":"192.168.20.254"}],[{**WAN,"gateway":"192.168.90.1"}],[{**LAN,"script":"id"}]):
            with self.assertRaises(ValueError):validate_settings(settings(rows))
