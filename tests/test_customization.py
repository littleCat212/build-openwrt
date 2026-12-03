import re
import json,sys,tempfile,unittest,subprocess,shutil
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from customization import validate_settings,validate_target_settings,validate_feature_packages,overlay_customization
class CustomizationTests(unittest.TestCase):
    def test_first_boot_exit_is_reported_without_uci_arguments(self):
        import os
        import shutil
        import subprocess

        if not shutil.which("sh"):
            self.skipTest("requires POSIX shell")
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            uci=root/"uci"
            logger=root/"logger"
            uci.write_text('#!/bin/sh\nif [ "$1" = commit ]; then exit 7; fi\nexit 0\n')
            logger.write_text('#!/bin/sh\nprintf "%s\\n" "$*"\n')
            uci.chmod(0o755)
            logger.chmod(0o755)
            path=overlay_customization(root/"overlay",{"hostname":"fixture-private-host"})
            path.write_text(path.read_text().replace("/dev/kmsg","/missing-rustwrt-kmsg-fixture"))
            result=subprocess.run(["sh",str(path)],env={**os.environ,"PATH":str(root)+os.pathsep+os.environ["PATH"]},capture_output=True,text=True)
            self.assertEqual(result.returncode,7)
            self.assertEqual(result.stdout.strip(),"-t rustwrt First-boot settings failed (exit 7)")
            self.assertNotIn("fixture-private-host",result.stdout+result.stderr)

    def test_incompatible_upstream_wan_logs_generic_skip(self):
        import os
        import shutil
        import subprocess

        if not shutil.which("sh"):
            self.skipTest("requires POSIX shell")
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            uci=root/"uci"
            logger=root/"logger"
            uci.write_text("#!/bin/sh\nexit 1\n")
            logger.write_text('#!/bin/sh\nprintf "%s\\n" "$*"\n')
            uci.chmod(0o755)
            logger.chmod(0o755)
            path=overlay_customization(root/"overlay",{"wanMode":"dhcp","wanMtu":"1452"})
            path.write_text(path.read_text().replace("/dev/kmsg","/missing-rustwrt-kmsg-fixture"))
            result=subprocess.run(["sh",str(path)],env={**os.environ,"PATH":str(root)+os.pathsep+os.environ["PATH"]},capture_output=True,text=True,check=True)
            self.assertEqual(result.stdout.strip(),"-t rustwrt WAN settings skipped: compatible upstream interface missing")
            self.assertNotIn("1452",result.stdout+result.stderr)

    def test_early_wan_skip_reaches_kernel_log_without_syslog(self):
        import os
        import shlex
        import shutil
        import subprocess

        if not shutil.which("sh"):
            self.skipTest("requires POSIX shell")
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            uci=root/"uci"
            uci.write_text("#!/bin/sh\nexit 1\n")
            uci.chmod(0o755)
            kmsg=root/"kmsg"
            kmsg.touch()
            path=overlay_customization(root/"overlay",{"wanMode":"dhcp"})
            text=path.read_text().replace("/dev/log",shlex.quote(str(root/"missing-log"))).replace("/dev/kmsg",shlex.quote(str(kmsg)))
            path.write_text(text)
            subprocess.run(["sh",str(path)],env={**os.environ,"PATH":str(root)+os.pathsep+os.environ["PATH"]},capture_output=True,text=True,check=True)
            self.assertEqual(kmsg.read_text(),"<4>rustwrt: WAN settings skipped: compatible upstream interface missing\n")

    def test_lan_ra_and_dhcpv4_can_be_configured_independently(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=overlay_customization(Path(tmp),{"dhcpEnabled":"0","lanIPv6":"1"})
            text=path.read_text()
            self.assertIn("dhcp.lan.ignore=1",text)
            self.assertIn("dhcp.lan.dhcpv4=disabled",text)
            self.assertIn("dhcp.lan.ra=server",text)
            self.assertIn("dhcp.lan.dhcpv6=server",text)

    def test_wwan_and_luci_landing(self):
        good={"wwanEnabled":"1","wwanRadio":"radio0","wwanSsid":"Fixture 'test'","wwanPsk":"a"*64,"networkRole":"router","luciHome":"interfaces"}
        self.assertEqual(validate_settings(good),{key:value for key,value in good.items() if key!="luciHome"})
        for changes in ({"wwanRadio":"../evil"},{"networkRole":"ap"},{"wwanEnabled":"0"}):
            with self.assertRaises(ValueError):validate_settings({**good,**changes})
        with self.assertRaises(ValueError):validate_feature_packages(good,{"luci"})
        validate_feature_packages(good,{"luci","wpad-basic-mbedtls","uhttpd"})
        with tempfile.TemporaryDirectory() as tmp:
            p=overlay_customization(Path(tmp),good);text=p.read_text()
            self.assertIn("network.wwan.proto=dhcp",text)
            self.assertIn("wireless.rustwrt_wwan.mode=sta",text)
            self.assertIn("firewall.$zone.network=wwan",text)
            self.assertNotIn("admin/network/network",text)
            if shutil.which("sh"):subprocess.run(["sh","-n",str(p)],check=True)
    def test_guarded_port_layout_and_ipv6(self):
        good={"portLayout":"eth0","ipv6Routing":"off","lanIPv6":"0","wanMode":"dhcp"}
        validate_target_settings(validate_settings(good),"kwrt","x86/64")
        with self.assertRaises(ValueError):validate_target_settings(good,"openwrt","mediatek/filogic")
        with self.assertRaises(ValueError):validate_settings({**good,"lanIPv6":"1"})
        with tempfile.TemporaryDirectory() as tmp:
            p=overlay_customization(Path(tmp),good);s=p.read_text()
            self.assertIn('uci -q revert network',s)
            self.assertIn('[ "$port" = eth0 ]',s)
            self.assertIn("network.wan6.proto=none",s)
            if shutil.which("sh"):subprocess.run(["sh","-n",str(p)],check=True)
    def test_network_roles_and_bundles(self):
        good={"lanIp":"192.168.2.2","lanPrefix":"24","lanDns":"1.1.1.1","networkRole":"side","dhcpEnabled":"0","wanMode":"none","lanIPv6":"0"}
        self.assertEqual(validate_settings(good),good)
        self.assertEqual(validate_settings({**good,"lanGateway":"192.168.3.1"}),{**good,"lanGateway":"192.168.3.1"})
        for bad in ({"dhcpEnabled":"1"},{"wanMode":"dhcp"},{"lanIPv6":"1"}):
            with self.assertRaises(ValueError):validate_settings({**good,**bad})
        with tempfile.TemporaryDirectory() as tmp:
            path=overlay_customization(Path(tmp),good)
            text=path.read_text()
            if shutil.which("sh"):subprocess.run(["sh","-n",str(path)],check=True)
            self.assertIn("network.lan_uplink.proto=dhcp",text)
            self.assertIn("network.lan_uplink.defaultroute=1",text)
            self.assertIn("network.lan_uplink.dns=1.1.1.1",text)
            self.assertNotIn("network.lan.gateway=192.168.2.1",text)
            self.assertIn("network.wan.proto=none",text)
            self.assertIn("dhcp.lan.ignore=1",text)
        validate_feature_packages({"dockerSupport":"1"},{"docker","dockerd"})
        with self.assertRaises(ValueError):validate_feature_packages({"dockerSupport":"1"},{"docker"})
    def test_valid_settings(self):
        settings={"language":"vi","hostname":"RustWRT-home","timezone":"Asia/Ho_Chi_Minh","lanIp":"192.168.88.1","lanPrefix":"24"}
        self.assertEqual(validate_settings(json.dumps(settings)),settings)
        with tempfile.TemporaryDirectory() as tmp:
            path=overlay_customization(Path(tmp),settings)
            text=path.read_text();self.assertIn("luci.main.lang=vi",text);self.assertIn("system.@system[0].timezone=ICT-7",text);self.assertIn("network.lan.ipaddr=192.168.88.1",text);self.assertIn("network.lan.netmask=255.255.255.0",text);self.assertIn("network.lan.proto",text)
            if shutil.which("sh"):subprocess.run(["sh","-n",str(path)],check=True)
    def test_required_ntp_without_other_customization(self):
        for raw in ({},{"ntpEnabled":"0"},{"ntpServers":"time.example.org"}):
            with tempfile.TemporaryDirectory() as tmp:
                text=overlay_customization(Path(tmp),validate_settings(raw)).read_text()
                self.assertIn("system.ntp.enabled=1",text)
                self.assertIn("/etc/init.d/sysntpd enable",text)
                self.assertIn(raw.get("ntpServers","0.openwrt.pool.ntp.org"),text)
    def test_invalid_settings(self):
        for bad in [{"hostname":"a;id"},{"hostname":"-bad"},{"timezone":"/tmp/evil"},{"language":"xx"},{"lanIp":"8.8.8.8"},{"lanIp":"192.168.0.255"},{"lanIp":"192.168.1.0"},{"lanIp":"192.168.1.128","lanPrefix":"25"},{"lanIp":"192.168.01.1"},{"lanPrefix":"99"},{"script":"id"}]:
            with self.subTest(bad=bad),self.assertRaises(ValueError):validate_settings(bad)

    def test_small_lan_subnet_gets_safe_dhcp_pool(self):
        with tempfile.TemporaryDirectory() as tmp:
            path=overlay_customization(Path(tmp),{"lanIp":"192.168.1.129","lanPrefix":"25"})
            text=path.read_text();self.assertIn("dhcp.lan.start=2",text);self.assertIn("dhcp.lan.limit=125",text);self.assertIn("dhcp.lan.ignore",text)

    def test_advanced_settings(self):
        good={"lanIp":"192.168.8.1","lanPrefix":"24","wanMode":"static","wanIp":"192.168.100.2","wanPrefix":"24","wanGateway":"192.168.100.1","dhcpEnabled":"1","dhcpStart":"50","dhcpLimit":"100","dhcpLease":"12h","ntpServers":"pool.ntp.org time.cloudflare.com","logSize":"256","wanDns":"1.1.1.1 9.9.9.9","wanMac":"02:ab:cd:ef:00:01","wifiSsid":"RustWRT 'test' $HOME","wifiCountry":"VN","lanIPv6":"0","flowOffload":"1","packetSteering":"1","rootfsSize":"512","sshPort":"2222","theme":"luci-theme-bootstrap","httpsRedirect":"1","serviceUpnp":"0"}
        self.assertEqual(validate_settings(good),good)
        with tempfile.TemporaryDirectory() as tmp:
            path=overlay_customization(Path(tmp),good)
            text=path.read_text()
            if shutil.which("sh"):subprocess.run(["sh","-n",str(path)],check=True);self.assertIn("network.wan.proto=static",text);self.assertIn("dhcp.lan.start=50",text);self.assertIn("dhcp.lan.limit=100",text);self.assertIn("firewall.@defaults[0].flow_offloading=1",text);self.assertIn("system.ntp.server=pool.ntp.org",text);self.assertIn("config_foreach rustwrt_ap wifi-iface",text);self.assertIn("/etc/init.d/miniupnpd disable",text)
            if shutil.which("sh"):subprocess.run(["sh","-n",str(Path(tmp)/"etc/uci-defaults/99-z-rustwrt-customization")],check=True)
        for bad in [{**good,"wanGateway":"10.0.0.1"},{**good,"wanIp":"192.168.8.2","wanGateway":"192.168.8.254"},{**good,"dhcpStart":"1"},{**good,"dhcpLimit":"300"},{"dhcpStart":"1"},{"dhcpEnabled":"0","dhcpLease":"12h"},{"wifiSsid":"a\nb"},{"wifiCountry":"XX"},{"wanMac":"01:00:00:00:00:01"},{"ntpServers":"host;id"},{"wanMode":"pptp"},{"sshKey":"PRIVATE KEY"},{"logSize":"99999"},{"lanIp":"192.168.1.1","lanPrefix":"8"}]:
            with self.subTest(bad=bad),self.assertRaises(ValueError):validate_settings(bad)
        with self.assertRaises(ValueError):validate_target_settings({"rootfsSize":"512"},"openwrt","mediatek/filogic")
        validate_target_settings({"rootfsSize":"1024"},"kwrt","x86/64")
        with self.assertRaises(ValueError):validate_target_settings({"rootfsSize":"512"},"kwrt","mediatek/filogic")
        with self.assertRaises(ValueError):validate_feature_packages({"httpsRedirect":"1"},{"luci-ssl","libustream-openssl20201210"})
        validate_feature_packages({"theme":"luci-theme-bootstrap","httpsRedirect":"1","dnsDnssec":"1"},{"luci-theme-bootstrap","luci-ssl","libustream-mbedtls","dnsmasq-full"})

    def test_complete_rustwrt_preset_emits_explicit_uci_settings(self):
        config=json.loads((Path(__file__).resolve().parents[1]/"public/customization.json").read_text(encoding="utf8"))
        preset={**config["preset"],"dhcpStart":"100","dhcpLimit":"150","rootfsSize":config["x86RootfsSize"]}
        settings=validate_settings(preset)
        self.assertEqual(settings,preset)
        validate_target_settings(settings,"openwrt","x86/64")
        validate_feature_packages(settings,{"luci-theme-bootstrap","dnsmasq","odhcpd","dropbear"})
        with tempfile.TemporaryDirectory() as tmp:
            path=overlay_customization(Path(tmp),settings);text=path.read_text()
            for expected in ("system.@system[0].hostname=RustWRT","system.@system[0].timezone=ICT-7","system.ntp.server=0.pool.ntp.org","network.lan.ipaddr=192.168.2.1","network.lan.mtu=1500","network.wan.proto=dhcp","network.wan.mtu=1500","network.wan.peerdns=0","network.wan.dns=1.1.1.1","network.wan.dns=1.0.0.1","dhcp.lan.ignore=0","dhcp.lan.start=100","dhcp.lan.limit=150","dhcp.lan.leasetime=12h","dhcp.@dnsmasq[0].dnssec=0","dhcp.lan.ra=server","dhcp.lan.dhcpv6=server","network.wan6.reqprefix=auto","wireless.$1.country=VN","wireless.$1.ssid=","dropbear.@dropbear[0].Port=22","uhttpd.main.redirect_https=0","firewall.@defaults[0].flow_offloading=1","network.globals.packet_steering=0","/etc/init.d/miniupnpd disable","/etc/init.d/cloudflared disable"):
                with self.subTest(expected=expected):self.assertIn(expected,text)
            if shutil.which("sh"):subprocess.run(["sh","-n",str(path)],check=True)

    def test_lighttpd_native_cgi_configuration(self):
        from package_policy import validate_selection,LUCI
        changes="-luci-light -uhttpd -uhttpd-mod-ubus "+" ".join(LUCI["directLighttpd"])
        selected=validate_selection(["base-files","luci-light","uhttpd","uhttpd-mod-ubus"],changes)
        self.assertNotIn("uhttpd",selected);self.assertNotIn("lighttpd-mod-proxy",selected)
        with self.assertRaises(ValueError):validate_feature_packages({},selected)
        with self.assertRaises(ValueError):validate_feature_packages({"webserver":"lighttpd","httpsRedirect":"1"},selected)
        validate_feature_packages({"webserver":"lighttpd","httpsRedirect":"0"},selected)
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);script=overlay_customization(root,{"webserver":"lighttpd"});text=script.read_text();conf=(root/"etc/lighttpd/lighttpd.conf").read_text()
            self.assertIn('"mod_cgi"',conf);self.assertIn('cgi.execute-x-only',conf);self.assertIn('url.access-deny',conf);self.assertNotIn('mod_proxy',conf);self.assertNotIn('127.0.0.1',conf)
            self.assertIn('luci.main.ubuspath=/cgi-bin/luci/admin/ubus',text);self.assertIn('lighttpd -t -f',text);self.assertIn('/etc/init.d/lighttpd disable',text)
            if shutil.which("sh"):subprocess.run(["sh","-n",str(script)],check=True)
    def test_nginx_native_collection(self):
        from package_policy import validate_selection
        defaults=["base-files","luci-light","uhttpd","uhttpd-mod-ubus"]
        selected=validate_selection(defaults,"-luci-light -uhttpd -uhttpd-mod-ubus luci-nginx")
        self.assertIn("nginx-ssl",selected);self.assertNotIn("uhttpd",selected);validate_feature_packages({"webserver":"nginx"},selected)
        with self.assertRaises(ValueError):validate_selection(defaults,"luci-nginx")

    def test_resolved_webserver_manifest(self):
        from custom_image import validate_webserver_manifest
        validate_webserver_manifest("nginx","luci-nginx 1-r1\nnginx-ssl 1.30.7-r1\nnginx-mod-luci 1-r1\n")
        with self.assertRaises(ValueError):validate_webserver_manifest("nginx","luci-nginx 1-r1\nnginx-ssl 1-r1\nnginx-mod-luci 1-r1\nuhttpd 1-r1\n")
        validate_webserver_manifest("lighttpd","lighttpd - 1-r1\nlighttpd-mod-cgi - 1-r1\nlighttpd-mod-access - 1-r1\nluci-base - 1-r1\nluci-mod-admin-full - 1-r1\ncgi-io - 1-r1\n")
        with self.assertRaises(ValueError):validate_webserver_manifest("lighttpd","lighttpd - 1-r1\n")

    def test_cloudflared_requires_package_and_sets_uci_and_boot_state(self):
        with self.assertRaises(ValueError):validate_feature_packages({"serviceCloudflared":"1"},set())
        validate_feature_packages({"serviceCloudflared":"1"},{"cloudflared"})
        with self.assertRaises(ValueError):validate_settings({"serviceTailscale":"1"})
        for value,action in [("1","enable"),("0","disable")]:
            with tempfile.TemporaryDirectory() as tmp:
                path=overlay_customization(Path(tmp),{"serviceCloudflared":value});text=path.read_text()
                self.assertIn("cloudflared.config.enabled="+value,text);self.assertIn("uci commit cloudflared",text);self.assertIn("/etc/init.d/cloudflared "+action,text);self.assertNotIn("tailscale",text);self.assertNotIn("token=",text)
                if shutil.which("sh"):subprocess.run(["sh","-n",str(path)],check=True)

    def test_private_credentials_and_wifi(self):
        from customization import validate_build_credentials
        h="$6$1234567890123456$p75c59j4brsk49wonotGv577JBwCwWWZBCkFQiQgjXmo.q9ZkXSKYH5HaZjdHjWzIE0SOoHDsDqCnptHMdc99."
        psk="f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"
        for bad in ({"rootPasswordHash":"password"},{"wifiPsk":"password"},{"wifiEnabled":"1"},{"wifiEncryption":"psk2","wifiSsid":"IEEE"}):
            with self.assertRaises(ValueError):validate_build_credentials(validate_settings(bad))
        settings={"rootPasswordHash":h,"wifiPsk":psk,"wifiSsid":"IEEE","wifiEncryption":"psk2","wifiEnabled":"1","wifiHidden":"1","wifiIsolate":"1","wifiChannel2g":"6","wifiChannel5g":"36"}
        validate_feature_packages(settings,{"luci-base","wpad-basic-mbedtls","dnsmasq","odhcpd"})
        with self.assertRaises(ValueError):validate_feature_packages(settings,{"base-files"})
        with tempfile.TemporaryDirectory() as tmp:
            script=overlay_customization(Path(tmp),settings);text=script.read_text()
            for fragment in (h,psk,"wireless.$1.encryption=psk2","wireless.$1.hidden=1","wireless.$1.isolate=1","wireless.$device.channel=6","wireless.$device.channel=36","wireless.$1.disabled=0","wireless.$device.disabled=0","case \"$band\" in 2g|5g)","/etc/.rustwrt-shadow.","mv -f \"$shadow_tmp\" /etc/shadow"):
                self.assertIn(fragment,text)
            self.assertNotIn("testpassword",text)
            if shutil.which("sh"):subprocess.run(["sh","-n",str(script)],check=True)

    def test_wan_protocols_and_split_wifi(self):
        from customization import validate_build_credentials
        pppoe={"wanMode":"pppoe","wanUsername":"test@example","wanPassword":"test'pass $%","wanMtu":"1492"}
        validate_build_credentials(validate_settings(pppoe));validate_feature_packages(pppoe,{"ppp","ppp-mod-pppoe"})
        with self.assertRaises(ValueError):validate_build_credentials({"wanMode":"pppoe"})
        with self.assertRaises(ValueError):validate_feature_packages(pppoe,set())
        v6={"wanMode":"static6","wanIPv6":"2001:db8::2","wanIPv6Prefix":"64","wanIPv6Gateway":"fe80::1","wanDns6":"2606:4700:4700::1111"}
        self.assertEqual(validate_settings(v6),v6)
        for bad in ({**v6,"wanIPv6Gateway":"2001:0db8:0:0:0:0:0:2"},{**v6,"wanIPv6Prefix":"129"},{**v6,"wanDns6":"ff02::1"},{"wanMode":"dhcp","wanUsername":"user"}):
            with self.assertRaises(ValueError):validate_settings(bad)
        wifi={"wifiEnabled":"1","wifiEncryption":"psk2","wifiLayout":"split","wifiSsid":"RustWRT","wifiPsk2g":"1"*64,"wifiPsk5g":"2"*64}
        validate_build_credentials(validate_settings(wifi))
        with self.assertRaises(ValueError):validate_build_credentials({**wifi,"wifiPsk5g":""})
        with self.assertRaises(ValueError):validate_settings({**wifi,"wifiSsid":"a"*30})
        fixtures=[(pppoe,["network.wan.proto=pppoe","network.wan.username=test@example","network.wan6.device=@wan"]),(v6,["network.wan.proto=none","network.wan6.proto=static","network.wan6.ip6addr=2001:db8::2/64","network.wan6.ip6gw=fe80::1"]),({"wanMode":"dhcpv6"},["network.wan.proto=none","network.wan6.proto=dhcpv6"]),({"wanMode":"none"},["network.wan.auto=0","network.wan6.auto=0"]),(wifi,["RustWRT-2G","RustWRT-5G","wireless.$1.key="+"1"*64,"wireless.$1.key="+"2"*64]),({"wifiEnabled":"0"},["wireless.$1.disabled=1"])]
        for settings,expected in fixtures:
            with tempfile.TemporaryDirectory() as tmp:
                script=overlay_customization(Path(tmp),settings);text=script.read_text()
                for fragment in expected:self.assertIn(fragment,text)
                if shutil.which("sh"):subprocess.run(["sh","-n",str(script)],check=True)

    def test_sae_open_and_cloudflared_credentials(self):
        from customization import validate_build_credentials
        token="eyJ"+"A"*80
        for encryption in ("sae","sae-mixed","none"):
            settings={"wifiEnabled":"1","wifiEncryption":encryption,"wifiLayout":"split","wifiSsid":"RustWRT","serviceCloudflared":"1","cloudflaredToken":token}
            if encryption!="none":settings["wifiPassphrase"]="test'password $"
            validate_build_credentials(validate_settings(settings));validate_feature_packages(settings,{"wpad-basic-mbedtls","cloudflared"})
            if encryption!="none":
                with self.assertRaises(ValueError):validate_feature_packages(settings,{"wpad-mini","cloudflared"})
            with tempfile.TemporaryDirectory() as tmp:
                script=overlay_customization(Path(tmp),settings);text=script.read_text()
                self.assertIn("wireless.$1.encryption="+encryption,text);self.assertIn("cloudflared.config.token="+token,text);self.assertIn("chmod 600 /etc/config/cloudflared",text)
                self.assertIn('case "$band" in '+("2g|5g|6g" if encryption=="sae" else "2g|5g"),text)
                if encryption=="none":self.assertIn('delete "wireless.$1.key"',text)
                else:self.assertIn('wireless.$1.ieee80211w='+('2' if encryption=="sae" else '1'),text)
                if shutil.which("sh"):subprocess.run(["sh","-n",str(script)],check=True)
        for invalid in ({"serviceCloudflared":"1","cloudflaredToken":"bad"},{"serviceCloudflared":"0","cloudflaredToken":token},{"wifiPassphrase":"short"}):
            with self.assertRaises(ValueError):validate_settings(invalid)
        from custom_image import validate_webserver_manifest
        with self.assertRaises(ValueError):validate_webserver_manifest("nginx","luci-nginx 1-r1\nnginx-ssl 1-r1\nnginx-mod-luci 1-r1\nuhttpd-mod-lua 1-r1\n")

    def test_disabled_ap_configuration_prepared_with_fresh_keys(self):
        settings={"wifiEnabled":"0","wifiSsid":"My WiFi","wifiEncryption":"psk2","wifiLayout":"split","wifiCountry":"VN","brandName":"My Router"}
        keys=[]
        for _ in range(2):
            with tempfile.TemporaryDirectory() as tmp:
                path=overlay_customization(Path(tmp),settings);text=path.read_text()
                self.assertIn('wireless.$1.disabled=1',text);self.assertIn('My WiFi-2G',text);self.assertIn('My WiFi-5G',text);self.assertIn('My WiFi-6G',text);self.assertIn('wireless.$1.encryption=psk2',text);self.assertNotIn('wireless.$device.disabled=0',text);keys.append(re.findall(r'wireless.\$1.key=([0-9a-f]{64})',text))
                if shutil.which("sh"):subprocess.run(["sh","-n",str(path)],check=True)
        self.assertEqual(len(keys[0]),2);self.assertNotEqual(keys[0],keys[1]);self.assertNotIn("wifiPsk2g",settings)
        with tempfile.TemporaryDirectory() as tmp:
            text=overlay_customization(Path(tmp),{**settings,"wifiPsk2g":"1"*64,"wifiPsk5g":"2"*64}).read_text();self.assertIn("1"*64,text);self.assertIn("2"*64,text)
        with self.assertRaises(ValueError):validate_settings({"brandName":"bad<script>"})
