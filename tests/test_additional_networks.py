import json,sys,tempfile,unittest,shutil,subprocess
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from customization import validate_settings,validate_target_settings,validate_feature_packages,overlay_customization,validate_build_credentials
LAN={"role":"lan","port":"eth2","proto":"static","ip":"192.168.20.1","prefix":"24","dhcp":"1"}
WAN={"role":"wan","port":"eth3","proto":"static","ip":"192.168.99.2","prefix":"24","gateway":"192.168.99.1","metric":"100"}
def settings(rows):return {"networkRole":"router","lanIp":"192.168.2.1","lanPrefix":"24","additionalNetworks":json.dumps(rows)}
class AdditionalNetworks(unittest.TestCase):
    def test_main_lan_dhcp4_and_dhcp6_independent(self):
        common={"lanIp":"192.168.2.1","lanPrefix":"24"}
        modes=[
            ({"dhcpEnabled":"0","lanIPv6":"1","lanDhcpv6":"1"},
             ("dhcp.lan.ignore=1","dhcp.lan.dhcpv4=disabled","dhcp.lan.ra=server","dhcp.lan.dhcpv6=server")),
            ({"dhcpEnabled":"1","dhcpStart":"100","dhcpLimit":"50","dhcpLease":"12h","lanIPv6":"0","lanDhcpv6":"0"},
             ("dhcp.lan.ignore=0","dhcp.lan.ra=disabled","dhcp.lan.dhcpv6=disabled")),
        ]
        for option,required in modes:
            s=validate_settings({**common,**option})
            with self.subTest(option=option),tempfile.TemporaryDirectory() as tmp:
                path=overlay_customization(Path(tmp),s)
                script=path.read_text()
                for key in required:self.assertIn(key,script)
                if shutil.which("sh"):subprocess.run(["sh","-n",str(path)],check=True)
        for bad in (
            {"dhcpEnabled":"0","dhcpStart":"100","lanIPv6":"1","lanDhcpv6":"1"},
            {"dhcpEnabled":"1","lanIPv6":"0","lanDhcpv6":"1"}
        ):
            with self.assertRaises(ValueError):validate_settings({**common,**bad})
    def test_main_lan_extended_dhcp_and_ra_uci(self):
        common={"lanIp":"192.168.2.1","lanPrefix":"24","dhcpEnabled":"1","dhcpDns":"9.9.9.9 1.1.1.1",
                "lanIPv6":"1","lanDhcpv6":"1","lanRaFlags":"managed-config","lanRaSlaac":"0",
                "lanRaDns":"0","lanRaLifetime":"900","lanRaPreference":"high","lanDhcpv6Assignall":"0",
                "lanDns6":"2001:4860:4860::8888"}
        with tempfile.TemporaryDirectory() as tmp:
            path=overlay_customization(Path(tmp),validate_settings(common));script=path.read_text()
            for expected in ("dhcp.lan.dhcp_option=6,9.9.9.9,1.1.1.1",
                             "dhcp.lan.ra_flags=managed-config","dhcp.lan.ra_flags=other-config",
                             "dhcp.lan.ra_slaac=0","dhcp.lan.ra_dns=0","dhcp.lan.ra_lifetime=900",
                             "dhcp.lan.ra_preference=high","dhcp.lan.dhcpv6_assignall=0",
                             "dhcp.lan.dns=2001:4860:4860::8888","uci commit dhcp"):
                self.assertIn(expected,script)
            if shutil.which("sh"):subprocess.run(["sh","-n",str(path)],check=True)
        slaac={**common,"dhcpEnabled":"0","dhcpDns":"","lanDhcpv6":"0",
               "lanRaFlags":"none","lanDhcpv6Assignall":"","lanRaSlaac":"1"}
        script=overlay_customization(Path(tempfile.mkdtemp()),validate_settings(slaac)).read_text()
        self.assertIn("dhcp.lan.ignore=1",script)
        self.assertIn("dhcp.lan.dhcpv6=disabled",script)
        self.assertIn("dhcp.lan.ra_flags=none",script)
        for invalid in ({"dhcpEnabled":"0","dhcpDns":"9.9.9.9"},
                        {"lanIPv6":"0","lanDhcpv6":"0","lanRaSlaac":"0"},
                        {"lanDhcpv6":"0","lanRaFlags":"managed-config"},
                        {"lanDhcpv6":"1","lanRaFlags":"none"},
                        {"lanDhcpv6":"0","lanDhcpv6Assignall":"0"},
                        {"lanRaLifetime":"500000"}):
            with self.subTest(invalid=invalid),self.assertRaises(ValueError):
                validate_settings({**common,**invalid})

    def test_additional_lan_extended_ra_and_dns6_uci(self):
        extra={**LAN,"zone":"guest","ra":"1","dhcpv6":"1","dns":"9.9.9.9",
               "dns6":"2001:4860:4860::8888","raFlags":"other-config","raSlaac":"0",
               "raDns":"0","raLifetime":"1800","raPreference":"low","dhcpv6Assignall":"0"}
        verified=validate_settings(settings([extra]))
        self.assertEqual(json.loads(verified["additionalNetworks"])[0],extra)
        with tempfile.TemporaryDirectory() as tmp:
            path=overlay_customization(Path(tmp),verified)
            script=path.read_text()
            for expected in ("dhcp.rwlan2.dhcp_option=6,9.9.9.9",
                             "dhcp.rwlan2.ra_flags=other-config","dhcp.rwlan2.ra_slaac=0",
                             "dhcp.rwlan2.ra_dns=0","dhcp.rwlan2.ra_lifetime=1800",
                             "dhcp.rwlan2.ra_preference=low","dhcp.rwlan2.dhcpv6_assignall=0",
                             "dhcp.rwlan2.dns=2001:4860:4860::8888","firewall.rwg2_dhcp6.dest_port=547"):
                self.assertIn(expected,script)
            if shutil.which("sh"):subprocess.run(["sh","-n",str(path)],check=True)
        for invalid in ({**extra,"ra":"0"}, {**extra,"dhcpv6":"0"},
                        {**extra,"raFlags":"none"},{**extra,"dns6":"8.8.8.8"},
                        {**extra,"raLifetime":"99999"},
                        {**extra,"dhcpv6":"0","raFlags":"none","dhcpv6Assignall":"0"}):
            with self.subTest(invalid=invalid),self.assertRaises(ValueError):
                validate_settings(settings([invalid]))

    def test_guest_zone(self):
        guest={**LAN,"zone":"guest","ra":"1","dhcpv6":"1"}
        normalized=validate_settings(settings([guest,WAN]))
        with tempfile.TemporaryDirectory() as tmp:
            script=overlay_customization(Path(tmp),normalized).read_text()
        for expected in ("firewall.rwg2.network=rwlan2","firewall.rwg2.forward=REJECT",
                         "firewall.rwg2_wan.dest=wan","firewall.rwg2_dhcp6.dest_port=547"):
            self.assertIn(expected,script)
        self.assertNotIn("firewall.$lan_zone.network=rwlan2",script)
        with self.assertRaises(ValueError):validate_settings(settings([{**WAN,"zone":"guest"}]))

    def test_guest_service_rules_follow_enabled_protocols(self):
        for dhcp, ra, dhcpv6 in (("1","0","0"),("0","1","1"),("1","1","0")):
            with self.subTest(dhcp=dhcp,ra=ra,dhcpv6=dhcpv6):
                row={**LAN,"zone":"guest","dhcp":dhcp,"ra":ra,"dhcpv6":dhcpv6}
                with tempfile.TemporaryDirectory() as tmp:
                    path=overlay_customization(Path(tmp),validate_settings(settings([row])))
                    script=path.read_text()
                    for fragment in ("firewall.rwg2.input=REJECT","firewall.rwg2.output=ACCEPT",
                                     "firewall.rwg2.forward=REJECT","firewall.rwg2_wan.dest=wan",
                                     "firewall.rwg2_dns.dest_port=53"):
                        self.assertIn(fragment,script)
                    self.assertEqual("firewall.rwg2_dhcp.dest_port=67" in script,dhcp=="1")
                    self.assertEqual("firewall.rwg2_dhcp6.dest_port=547" in script,ra=="1" and dhcpv6=="1")
                    self.assertEqual("firewall.rwg2_nd.family=ipv6" in script,ra=="1")
                    self.assertNotIn("firewall.$lan_zone.network=rwlan2",script)
                    self.assertNotIn("firewall.rwg2_wan.dest=lan",script)
                    if shutil.which("sh"):subprocess.run(["sh","-n",str(path)],check=True)

    def test_guest_lans_use_distinct_zones_and_legacy_lans_stay_trusted(self):
        other={**LAN,"port":"eth4","ip":"192.168.40.1","zone":"guest"}
        for first in (LAN,{**LAN,"zone":"lan"},{**LAN,"zone":"guest"}):
            with self.subTest(zone=first.get("zone","legacy")),tempfile.TemporaryDirectory() as tmp:
                script=overlay_customization(Path(tmp),validate_settings(settings([first,other]))).read_text()
                self.assertIn("firewall.rwg4.network=rwlan4",script)
                self.assertIn("firewall.rwg4_wan.dest=wan",script)
                self.assertEqual("firewall.rwg2.network=rwlan2" in script,first.get("zone")=="guest")
                self.assertEqual("firewall.$lan_zone.network=rwlan2" in script,first.get("zone")!="guest")
                self.assertNotIn("firewall.rwg4_wan.dest=rwg2",script)
        for zone in ("", "trusted", "wan", "guest;reboot"):
            with self.subTest(invalid=zone),self.assertRaises(ValueError):
                validate_settings(settings([{**LAN,"zone":zone}]))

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

    def test_extended_wan_protocols(self):
        ppp={"role":"wan","port":"eth3","proto":"pppoe","metric":"100"}
        v6={"role":"wan","port":"eth4","proto":"dhcpv6","metric":"110"}
        fixed={"role":"wan","port":"eth5","proto":"static6","metric":"120","ip":"2001:db8:2::2","prefix":"64","gateway":"fe80::1"}
        off={"role":"wan","port":"eth6","proto":"none"}
        raw=settings([ppp,v6,fixed,off]);creds=json.dumps({"eth3":{"username":"fixture-user","password":"fixture-secret"}})
        s=validate_settings({**raw,"extraWanCredentials":creds})
        validate_build_credentials(s)
        with self.assertRaises(ValueError):validate_build_credentials(validate_settings(raw))
        with self.assertRaises(ValueError):validate_settings({**raw,"ipv6Routing":"off"})
        with self.assertRaises(ValueError):validate_settings(settings([fixed,{**fixed,"port":"eth7","metric":"130","ip":"2001:db8:2::3"}]))
        with self.assertRaises(ValueError):validate_feature_packages(s,{"firewall4"})
        validate_feature_packages(s,{"firewall4","ppp","ppp-mod-pppoe","odhcp6c"})
        with tempfile.TemporaryDirectory() as tmp:
            path=overlay_customization(Path(tmp),s);script=path.read_text()
            for fragment in ("network.rwwan3.proto=pppoe","network.rwwan3.username=fixture-user","network.rwwan3.password=fixture-secret","network.rwwan4.proto=dhcpv6","network.rwwan4.reqprefix=no","network.rwwan5.proto=static","network.rwwan5.ip6addr=2001:db8:2::2/64","network.rwwan5.ip6gw=fe80::1","network.rwwan6.proto=none","network.rwwan6.auto=0"):
                self.assertIn(fragment,script)
            self.assertNotIn("firewall.$wan_zone.network=rwwan6",script)
            self.assertEqual(path.stat().st_mode&0o777,0o700)
            if shutil.which("sh"):subprocess.run(["sh","-n",str(path)],check=True)

    def test_full_interface_options(self):
        raw={**settings([{**LAN,"mtu":"1500","dhcpStart":"100","dhcpLimit":"50","dhcpLease":"6h"},{**WAN,"metric":"5","dns":"9.9.9.9","mtu":"1492","mac":"02:00:00:00:00:01"}]),"wanMode":"dhcp","wanMetric":"20"}
        s=validate_settings(raw)
        with self.assertRaises(ValueError):validate_settings({**raw,"wanMetric":"5"})
        with tempfile.TemporaryDirectory() as tmp:
            path=overlay_customization(Path(tmp),s);text=path.read_text()
            for frag in ("network.wan.metric=20","network.wan6.metric=20","network.rwwan3.metric=5","network.rwwan3.mtu=1492","network.rwwan3.dns=9.9.9.9","network.rwwan3.macaddr=02:00:00:00:00:01","dhcp.rwlan2.start=100","dhcp.rwlan2.limit=50","dhcp.rwlan2.leasetime=6h"):
                self.assertIn(frag,text)
            if shutil.which("sh"):subprocess.run(["sh","-n",str(path)],check=True)

    def test_extra_lan_dns_ra_and_default_route(self):
        s=validate_settings(settings([{**LAN,"dns":"9.9.9.9 1.1.1.1","ra":"1"},{**WAN,"defaultRoute":"0"}]))
        with self.assertRaises(ValueError):validate_feature_packages(s,{"firewall4","dnsmasq"})
        validate_feature_packages(s,{"firewall4","dnsmasq","odhcpd-ipv6only"})
        with tempfile.TemporaryDirectory() as tmp:
            path=overlay_customization(Path(tmp),s);script=path.read_text()
            for frag in ("dhcp.rwlan2.dhcp_option=6,9.9.9.9,1.1.1.1","network.lan.ip6assign=64","network.rwlan2.ip6assign=64","dhcp.rwlan2.ra=server","network.rwwan3.defaultroute=0"):
                self.assertIn(frag,script)
            if shutil.which("sh"):subprocess.run(["sh","-n",str(path)],check=True)

    def test_static_wan_without_default_route_omits_gateway(self):
        v6={"role":"wan","port":"eth4","proto":"static6","metric":"110","ip":"2001:db8:2::2","prefix":"64","gateway":"fe80::1","defaultRoute":"0"}
        s=validate_settings(settings([{**WAN,"defaultRoute":"0"},v6]))
        with tempfile.TemporaryDirectory() as tmp:
            text=overlay_customization(Path(tmp),s).read_text()
            self.assertIn("network.rwwan3.defaultroute=0",text)
            self.assertIn("network.rwwan4.defaultroute=0",text)
            self.assertNotIn("network.rwwan3.gateway=",text)
            self.assertNotIn("network.rwwan4.ip6gw=",text)

    def test_dual_stack_wan_has_independent_ipv6_and_prefix_delegation(self):
        dual={**WAN,"ipv6Mode":"dhcpv6","pd":"auto","dns":"9.9.9.9","dns6":"2606:4700:4700::1111"}
        other={"role":"wan","port":"eth4","proto":"dhcp","metric":"200","ipv6Mode":"dhcpv6","pd":"no"}
        s=validate_settings(settings([dual,other]))
        with self.assertRaisesRegex(ValueError,"odhcp6c"):validate_feature_packages(s,{"firewall4"})
        validate_feature_packages(s,{"firewall4","odhcp6c"})
        with self.assertRaisesRegex(ValueError,"Port reassignment"):validate_target_settings({**s,"portLayout":"swap"},"kwrt","x86/64")
        with self.assertRaises(ValueError):validate_settings({**settings([dual]),"ipv6Routing":"off"})
        with self.assertRaises(ValueError):validate_settings(settings([{**dual,"ipv6Mode":"","pd":""}]))
        with tempfile.TemporaryDirectory() as tmp:
            path=overlay_customization(Path(tmp),s)
            text=path.read_text()
            for fragment in ("network.rwwan3.dns=9.9.9.9","network.rwwan3v6.device=eth3","network.rwwan3v6.reqprefix=auto","network.rwwan3v6.dns=2606:4700:4700::1111","network.rwwan4v6.reqprefix=no","firewall.$wan_zone.network=rwwan3v6"):
                self.assertIn(fragment,text)
            self.assertNotIn("network.wan6.dns=",text)
            if shutil.which("sh"):subprocess.run(["sh","-n",str(path)],check=True)

    def test_lan_dhcpv6_toggle_keeps_router_advertisements(self):
        lan_ra={**LAN,"ra":"1","dhcp":"0","dhcpv6":"1"}
        raw={**settings([lan_ra]),"lanIPv6":"1","lanDhcpv6":"0"}
        configured=validate_settings(raw)
        self.assertEqual(json.loads(configured["additionalNetworks"])[0]["dhcpv6"],"1")
        for invalid in (
            {**raw,"lanIPv6":"0","lanDhcpv6":"1"},
            {**raw,"additionalNetworks":json.dumps([{**lan_ra,"ra":"0"}])},
            {**raw,"additionalNetworks":json.dumps([{**WAN,"dhcpv6":"0"}])},
        ):
            with self.assertRaises(ValueError):validate_settings(invalid)
        with tempfile.TemporaryDirectory() as tmp:
            path=overlay_customization(Path(tmp),configured)
            script=path.read_text()
            for command in (
                "dhcp.lan.ra=server","dhcp.lan.dhcpv6=disabled","dhcp.lan.ra_slaac=1",
                "dhcp.lan.ra_flags=none","dhcp.rwlan2.dhcpv4=disabled",
                "dhcp.rwlan2.ra=server","dhcp.rwlan2.dhcpv6=server",
                "dhcp.rwlan2.ra_flags=managed-config",
            ):
                self.assertIn(command,script)
            if shutil.which("sh"):subprocess.run(["sh","-n",str(path)],check=True)
