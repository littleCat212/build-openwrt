"""Validate structured firmware settings and emit a narrowly scoped first-boot UCI script."""
import ipaddress,json,re,shlex,secrets
from pathlib import Path
from contract_limits import MAX_SETTINGS_BYTES,MAX_BUILD_REQUEST_BYTES,MAX_QUEUE_PAYLOAD_BYTES,utf8_bytes
CONFIG=json.loads((Path(__file__).resolve().parents[1]/"public/customization.json").read_text(encoding="utf8"))
FIELDS={"language","hostname","timezone","lanIp","lanPrefix",*CONFIG["fields"],"rootPasswordHash","wifiPsk","wifiPsk2g","wifiPsk5g","wanUsername","wanPassword","wifiPassphrase","cloudflaredToken","wwanPsk","hotspotKeys","extraWanCredentials"}
def ipv6_unicast(value):
    if not re.fullmatch(r"[0-9A-Fa-f:]+",value):raise ValueError("Invalid IPv6 address")
    address=ipaddress.IPv6Address(value)
    if address.is_unspecified or address.is_loopback or address.is_multicast:raise ValueError("Invalid IPv6 unicast address")
    return address

def validate_additional_networks(value, settings=None):
    settings=settings or {}
    try:rows=json.loads(value)
    except (ValueError,TypeError):raise ValueError("Invalid additional interfaces")
    if len(value)>4096 or not isinstance(rows,list) or len(rows)>6:raise ValueError("Maximum six additional interfaces")
    ports=set();metrics={settings.get("wanMetric","10")} if settings.get("wanMode") not in (None,"none") else set();ranges=[];ranges6=[];result=[]
    def add_range6(ip,prefix):
        addr=ipv6_unicast(ip)
        if not re.fullmatch(r"[1-9][0-9]{0,2}",prefix) or int(prefix)>128:raise ValueError("Invalid IPv6 prefix")
        net=ipaddress.IPv6Network(f"{addr}/{prefix}",strict=False)
        if any(net.overlaps(r) for r in ranges6):raise ValueError("IPv6 interface subnets overlap")
        ranges6.append(net);return addr
    if settings.get("wanMode")=="static6" and settings.get("wanIPv6"):add_range6(settings["wanIPv6"],settings["wanIPv6Prefix"])
    def add_range(ip,prefix,private_only):
        address=ipaddress.IPv4Address(ip)
        if prefix not in CONFIG["netmasks"]:raise ValueError("Invalid interface prefix")
        net=ipaddress.IPv4Network(f"{ip}/{prefix}",strict=False)
        if address in (net.network_address,net.broadcast_address):raise ValueError("Invalid interface host address")
        if private_only and not any(net.subnet_of(ipaddress.IPv4Network(n)) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")):raise ValueError("Additional LAN requires a private subnet")
        if any(net.overlaps(r) for r in ranges):raise ValueError("Interface subnets overlap")
        ranges.append(net);return net
    if settings.get("lanIp"):add_range(settings["lanIp"],settings.get("lanPrefix","24"),True)
    if settings.get("wanMode")=="static" and settings.get("wanIp"):add_range(settings["wanIp"],settings["wanPrefix"],False)
    for r in rows:
        if not isinstance(r,dict) or any(k not in ("role","port","proto","ip","prefix","gateway","dhcp","metric","mtu","mac","dns","dhcpStart","dhcpLimit","dhcpLease","pd","ra","defaultRoute","ipv6Mode","dns6","dhcpv6","zone","raFlags","raSlaac","raDns","raLifetime","raPreference","dhcpv6Assignall") or not isinstance(v,str) for k,v in r.items()) or r.get("role") not in ("lan","wan") or not re.fullmatch(r"eth(?:[2-9]|[12][0-9]|3[01])",r.get("port","")) or r["port"] in ports:raise ValueError("Use distinct Ethernet ports eth2-eth31")
        ports.add(r["port"])
        opts={}
        if "zone" in r:
            if r["role"]!="lan" or r["zone"] not in ("lan","guest"):
                raise ValueError("Invalid LAN firewall zone")
            opts["zone"]=r["zone"]
        if r.get("mtu"):
            if not re.fullmatch(r"[1-9][0-9]{2,3}",r["mtu"]) or not 1280<=int(r["mtu"])<=9000:raise ValueError("MTU must be 1280-9000")
            opts["mtu"]=r["mtu"]
        if r.get("mac"):
            if not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}",r["mac"]) or int(r["mac"][:2],16)&1 or r["mac"]=="00:00:00:00:00:00":raise ValueError("Invalid MAC address")
            opts["mac"]=r["mac"].lower()

        row={"role":r["role"],"port":r["port"],"proto":r.get("proto","")}
        if r["role"]=="lan":
            if r.get("proto")!="static" or r.get("dhcp") not in ("0","1") or r.get("gateway") or r.get("metric") or not r.get("ip") or r.get("prefix") not in CONFIG["netmasks"]:raise ValueError("Additional LAN requires IP, prefix and DHCP setting")
            net=add_range(r["ip"],r["prefix"],True)
            if any(r.get(k) for k in ("pd","defaultRoute","ipv6Mode")):raise ValueError("Invalid LAN setting")
            if r.get("ra"):
                if r["ra"] not in ("0","1"):raise ValueError("Invalid LAN IPv6 setting")
                if r["ra"]=="1" and settings.get("ipv6Routing")=="off":raise ValueError("Enable IPv6 routing for LAN RA")
                opts["ra"]=r["ra"]
            if "dhcpv6" in r:
                if r["dhcpv6"] not in ("0","1") or r["dhcpv6"]=="1" and r.get("ra")!="1":
                    raise ValueError("LAN DHCPv6 requires router advertisements")
                opts["dhcpv6"]=r["dhcpv6"]
            extra6=("raFlags","raSlaac","raDns","raLifetime","raPreference","dhcpv6Assignall","dns6")
            if any(k in r for k in extra6) and r.get("ra")!="1":raise ValueError("Advanced IPv6 settings require LAN router advertisements")
            for key,choices in {"raFlags":("managed-config","other-config","none"),"raSlaac":("0","1"),"raDns":("0","1"),"raLifetime":("0","900","1800","2700"),"raPreference":("low","medium","high"),"dhcpv6Assignall":("0","1")}.items():
                if key in r:
                    if r[key] not in choices:raise ValueError("Invalid LAN IPv6 "+key)
                    opts[key]=r[key]
            if (r.get("raFlags") in ("managed-config","other-config") and r.get("dhcpv6")!="1" or r.get("raFlags")=="none" and r.get("dhcpv6")=="1"):raise ValueError("RA flags conflict with DHCPv6 mode")
            if "dhcpv6Assignall" in r and r.get("dhcpv6")!="1":raise ValueError("DHCPv6 address assignment requires DHCPv6 server")
            if r.get("dns6"):
                servers=r["dns6"].split()
                if len(servers)>4:raise ValueError("Maximum four IPv6 DNS servers")
                for ip in servers:ipv6_unicast(ip)
                opts["dns6"]=" ".join(dict.fromkeys(servers))
            if r["dhcp"]=="1":
                if r.get("dns"):
                    servers=r["dns"].split()
                    if not servers or len(servers)>4:raise ValueError("Maximum four DNS servers")
                    for ip in servers:ipaddress.IPv4Address(ip)
                    opts["dns"]=" ".join(dict.fromkeys(servers))
                if r.get("dhcpStart") or r.get("dhcpLimit"):
                    if not all(re.fullmatch(r"[1-9][0-9]{0,5}",r.get(k,"")) for k in ("dhcpStart","dhcpLimit")):raise ValueError("Invalid DHCP pool")
                    first=int(net.network_address)+int(r["dhcpStart"]);last=first+int(r["dhcpLimit"])-1
                    if last>=int(net.broadcast_address) or first<=int(ipaddress.IPv4Address(r["ip"]))<=last:raise ValueError("DHCP pool overlaps the router or exceeds the LAN subnet")
                    opts.update(dhcpStart=r["dhcpStart"],dhcpLimit=r["dhcpLimit"])
                if r.get("dhcpLease"):
                    if not re.fullmatch(r"[1-9][0-9]{0,3}[mhd]",r["dhcpLease"]):raise ValueError("Invalid DHCP lease")
                    opts["dhcpLease"]=r["dhcpLease"]
            elif any(r.get(k) for k in ("dns","dhcpStart","dhcpLimit","dhcpLease")):raise ValueError("DHCP settings require an enabled DHCP server")

            row.update(ip=r["ip"],prefix=r["prefix"],dhcp=r["dhcp"])
        else:
            if r.get("proto") not in ("dhcp","static","pppoe","dhcpv6","static6","none") or any(r.get(k) for k in ("dhcp","dhcpStart","dhcpLimit","dhcpLease","ra")) or "dhcpv6" in r:raise ValueError("Invalid additional WAN protocol")
            if r["proto"]=="none":
                if any(r.get(k) for k in ("ip","prefix","gateway","metric","dns","pd","mtu","mac","defaultRoute","ipv6Mode","dns6")):raise ValueError("Disabled WAN cannot specify addressing")
                result.append(row);continue
            if r.get("ipv6Mode") and (r["ipv6Mode"]!="dhcpv6" or r["proto"] not in ("dhcp","static","pppoe")):raise ValueError("Invalid additional WAN IPv6 mode")
            if (r["proto"] in ("dhcpv6","static6") or r.get("ipv6Mode")) and settings.get("ipv6Routing")=="off":raise ValueError("Enable IPv6 routing for IPv6 WAN")
            if not re.fullmatch(r"(?:0|[1-9][0-9]{0,3})",r.get("metric","")):raise ValueError("WAN route metric must be 0-9999")
            if r["metric"] in metrics:raise ValueError("WAN route metrics must be distinct")
            metrics.add(r["metric"]);row["metric"]=r["metric"]
            if r.get("defaultRoute"):
                if r["defaultRoute"] not in ("0","1"):raise ValueError("Invalid default route setting")
                opts["defaultRoute"]=r["defaultRoute"]
            if r["proto"]=="static":
                if not r.get("ip") or r.get("prefix") not in CONFIG["netmasks"] or not r.get("gateway"):raise ValueError("Static WAN requires IP, prefix and gateway")
                net=add_range(r["ip"],r["prefix"],False);g=ipaddress.IPv4Address(r["gateway"])
                if g not in net or g in (net.network_address,net.broadcast_address,ipaddress.IPv4Address(r["ip"])):raise ValueError("WAN gateway must be a distinct host in the WAN subnet")
                row.update(ip=r["ip"],prefix=r["prefix"],gateway=r["gateway"])
            elif r["proto"]=="static6":
                if not all(r.get(k) for k in ("ip","prefix","gateway")):raise ValueError("Static IPv6 requires address, prefix and distinct gateway")
                addr=add_range6(r["ip"],r["prefix"]);gateway=ipv6_unicast(r["gateway"])
                if addr==gateway or addr.is_link_local:raise ValueError("Static IPv6 requires address, prefix and distinct gateway")
                row.update(ip=str(addr),prefix=r["prefix"],gateway=str(gateway))
            elif any(r.get(k) for k in ("ip","prefix","gateway")):raise ValueError("Dynamic WAN cannot specify a static address")
            if r.get("dns"):
                servers=r["dns"].split()
                if not servers or len(servers)>4:raise ValueError("Maximum four DNS servers")
                for ip in servers:
                    if r["proto"] in ("dhcpv6","static6"):ipv6_unicast(ip)
                    else:ipaddress.IPv4Address(ip)
                opts["dns"]=" ".join(dict.fromkeys(servers))
            if r.get("ipv6Mode"):opts["ipv6Mode"]=r["ipv6Mode"]
            if r.get("dns6"):
                servers=r["dns6"].split()
                if not r.get("ipv6Mode") or not servers or len(servers)>4:raise ValueError("Invalid additional WAN IPv6 DNS servers")
                for ip in servers:ipv6_unicast(ip)
                opts["dns6"]=" ".join(dict.fromkeys(servers))
            if r.get("pd"):
                if r["proto"]!="dhcpv6" and not r.get("ipv6Mode") or r["pd"] not in ("auto","no"):raise ValueError("Invalid Prefix Delegation")
                opts["pd"]=r["pd"]
        row.update(opts);result.append(row)
    return json.dumps(result,separators=(",",":")) if result else ""

def validate_hotspots(value, settings=None):
    try:rows=json.loads(value)
    except (ValueError,TypeError):raise ValueError("Invalid hotspot configuration")
    if len(value)>1024 or not isinstance(rows,list) or len(rows)>4:raise ValueError("Maximum four additional hotspots")
    ids=set();ssids=set();result=[]
    main=(settings or {}).get("wifiSsid","")
    main_names={main} if main else set()
    if main and settings.get("wifiLayout")=="split":
        main_names.update(main+"-"+band for band in ("2G","5G","6G"))
    lans={r["port"] for r in json.loads(settings.get("additionalNetworks") or "[]") if r["role"]=="lan"} if settings is not None else set()
    for r in rows:
        if not isinstance(r,dict) or not {"id","radio","ssid","isolate"}.issubset(r) or set(r)-{"id","radio","ssid","isolate","enabled","hidden","encryption","network"} or any(not isinstance(v,str) for v in r.values()) or not re.fullmatch(r"h[1-4]",r["id"]) or r["id"] in ids or not re.fullmatch(r"radio[0-7]",r["radio"]) or r["isolate"] not in ("0","1"):raise ValueError("Invalid hotspot configuration")
        if not r["ssid"].strip() or any(ord(c)<32 or ord(c)==127 for c in r["ssid"]) or len(r["ssid"].encode("utf8"))>32:raise ValueError("Hotspot SSID must be 1-32 bytes")
        if r["ssid"] in main_names:raise ValueError("Hotspot SSID conflicts with the Main AP")
        if r["ssid"] in ssids:raise ValueError("Hotspot SSID is already in use by another hotspot")
        opts={}
        if "network" in r:
            network=r["network"]
            if network!="lan" and (not re.fullmatch(r"eth(?:[2-9]|[12][0-9]|3[01])",network) or settings is not None and network not in lans):
                raise ValueError("Choose an existing LAN for the hotspot")
            opts["network"]=network
        for key in ("enabled","hidden"):
            if key in r:
                if r[key] not in ("0","1"):raise ValueError("Invalid hotspot configuration")
                opts[key]=r[key]
        if "encryption" in r:
            if r["encryption"] not in ("psk2","sae","sae-mixed","none"):raise ValueError("Invalid hotspot configuration")
            opts["encryption"]=r["encryption"]
        ids.add(r["id"]);ssids.add(r["ssid"]);result.append({**{k:r[k] for k in ("id","radio","ssid","isolate")},**opts})
    return json.dumps(result,separators=(",",":"),ensure_ascii=False) if result else ""

def validate_hotspot_keys(value,settings):
    try:keys=json.loads(value)
    except (ValueError,TypeError):raise ValueError("Invalid hotspot keys")
    rows=[r for r in json.loads(settings.get("hotspots","[]")) if r.get("encryption")!="none"]
    ids=[r["id"] for r in rows]
    if not ids or not isinstance(keys,dict) or set(keys)!=set(ids) or any(not isinstance(keys[r["id"]],str) or not re.fullmatch(r"[ -~]{8,63}" if r.get("encryption") in ("sae","sae-mixed") else r"[a-f0-9]{64}",keys[r["id"]]) for r in rows):raise ValueError("Invalid hotspot keys")
    return json.dumps({k:keys[k] for k in ids},separators=(",",":"))


def validate_extra_wan_credentials(value,settings):
    try:data=json.loads(value)
    except (TypeError,ValueError):raise ValueError("Invalid additional PPPoE credentials")
    ports=[r["port"] for r in json.loads(settings.get("additionalNetworks","[]")) if r["proto"]=="pppoe"]
    if not ports or not isinstance(data,dict) or set(data)!=set(ports):raise ValueError("Invalid additional PPPoE credentials")
    for pair in data.values():
        if not isinstance(pair,dict) or set(pair)!={"username","password"} or any(not isinstance(v,str) or not re.fullmatch(r"[ -~]{1,128}",v) for v in pair.values()):raise ValueError("Invalid additional PPPoE credentials")
    return json.dumps({p:{"username":data[p]["username"],"password":data[p]["password"]} for p in ports},separators=(",",":"))

def validate_settings(raw):
    if raw is None or raw=="":return {}
    if isinstance(raw,str):
        if utf8_bytes(raw)>MAX_SETTINGS_BYTES:raise ValueError("Customization too large")
        try:raw=json.loads(raw)
        except json.JSONDecodeError as e:raise ValueError("Invalid customization JSON") from e
    if not isinstance(raw,dict) or any(k not in FIELDS or not isinstance(v,str) for k,v in raw.items()):raise ValueError("Invalid customization field")
    if utf8_bytes(json.dumps(raw,ensure_ascii=False,separators=(",",":")))>MAX_SETTINGS_BYTES:raise ValueError("Customization too large")
    out={}
    if lang:=raw.get("language"):
        if lang!="auto" and lang not in CONFIG["languages"]:raise ValueError("Invalid LuCI language")
        out["language"]=lang
    if host:=raw.get("hostname"):
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?",host):raise ValueError("Invalid hostname")
        out["hostname"]=host
    if zone:=raw.get("timezone"):
        if zone not in CONFIG["timezones"]:raise ValueError("Unsupported timezone")
        out["timezone"]=zone
    prefix=raw.get("lanPrefix") or "24"
    if prefix not in CONFIG["netmasks"]:raise ValueError("Unsupported LAN prefix")
    if address:=raw.get("lanIp"):
        ip=ipaddress.IPv4Address(address)
        network=ipaddress.IPv4Network(f"{address}/{prefix}",strict=False)
        if not any(network.subnet_of(ipaddress.IPv4Network(n)) for n in ("10.0.0.0/8","172.16.0.0/12","192.168.0.0/16")):raise ValueError("Use a private LAN subnet")
        if ip in (network.network_address,network.broadcast_address):raise ValueError("LAN address cannot be a network or broadcast address")
        out.update(lanIp=str(ip),lanPrefix=prefix)
    for key,spec in CONFIG["fields"].items():
        value=raw.get(key,"")
        if not value:continue
        kind=spec["type"]
        if kind=="hotspots":
            out[key]=validate_hotspots(value);continue
        if kind=="interfaces":
            out[key]=validate_additional_networks(value);continue
        if kind=="kernel":
            if not re.fullmatch(r"[0-9]{1,3}[.][0-9]{1,3}[.][0-9]{1,5}",value):raise ValueError("Invalid kernel version")
            out[key]=value;continue

        def invalid():raise ValueError("Invalid "+spec["label"])
        if kind=="enum":
            if value not in spec["options"]:invalid()
        elif kind=="integer":
            if not re.fullmatch(r"0|[1-9][0-9]*",value) or len(value)>10 or not spec["min"]<=int(value)<=spec["max"]:invalid()
        elif kind=="rootfsExpand":
            if value.lower()=="auto":value="auto"
            elif value!="0" and (not re.fullmatch(r"[1-9][0-9]{0,7}",value) or not spec["min"]<=int(value)<=spec["max"]):invalid()
        elif kind=="ipv4":ipaddress.IPv4Address(value)
        elif kind=="ipv6":ipv6_unicast(value)
        elif kind=="prefix":
            if value not in CONFIG["netmasks"]:invalid()
        elif kind in ("hosts","ipv4list","ipv6list"):
            parts=value.split()
            if not parts or len(parts)>spec["max"]:invalid()
            for part in parts:
                if kind=="ipv4list":ipaddress.IPv4Address(part)
                elif kind=="ipv6list":ipv6_unicast(part)
                elif len(part)>253 or not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?",x) for x in part.split(".")):invalid()
            value=" ".join(dict.fromkeys(parts))
        elif kind=="mac":
            if not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}",value) or int(value[:2],16)&1 or value=="00:00:00:00:00:00":invalid()
            value=value.lower()
        elif kind=="lease":
            if not re.fullmatch(r"[1-9][0-9]{0,3}[mhd]",value):invalid()
        elif kind=="brand":
            if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9 ._-]{0,30}[A-Za-z0-9])?",value):invalid()
        elif kind=="ssid":
            if re.search(r"[\x00-\x1f\x7f]",value) or len(value.encode("utf8"))>32:invalid()
        elif kind=="sshkey":
            if not re.fullmatch(r"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}",value):invalid()
        elif kind=="theme":
            if not re.fullmatch(r"luci-theme-[a-z0-9][a-z0-9-]{0,63}",value):invalid()
        else:invalid()
        if key not in ("luciHome","ntpEnabled"):out[key]=value
    if value:=raw.get("rootPasswordHash"):
        if not re.fullmatch(r"\$6\$[./0-9A-Za-z]{16}\$[./0-9A-Za-z]{86}",value):raise ValueError("Invalid root password hash")
        out["rootPasswordHash"]=value
    for key in ("wifiPsk","wifiPsk2g","wifiPsk5g"):
        if value:=raw.get(key):
            if not re.fullmatch(r"[a-f0-9]{64}",value):raise ValueError("Invalid Wi-Fi key")
            out[key]=value
    for key in ("wanUsername","wanPassword"):
        if value:=raw.get(key):
            if not re.fullmatch(r"[ -~]{1,128}",value):raise ValueError("Invalid PPPoE credentials")
            out[key]=value
    if value:=raw.get("wifiPassphrase"):
        if not re.fullmatch(r"[ -~]{8,63}",value):raise ValueError("Invalid Wi-Fi passphrase")
        out["wifiPassphrase"]=value
    if value:=raw.get("cloudflaredToken"):
        if not re.fullmatch(r"[A-Za-z0-9_+/-]{20,2048}={0,2}",value):raise ValueError("Invalid Cloudflared tunnel token")
        if out.get("serviceCloudflared")!="1":raise ValueError("Cloudflared token requires enabled service")
        out["cloudflaredToken"]=value
    if out.get("portLayout") in ("swap","eth0") and out.get("networkRole") in ("side","ap"):raise ValueError("Ethernet port assignment requires router mode")
    if out.get("ipv6Routing")=="off" and (out.get("wanMode") in ("dhcpv6","static6") or out.get("lanIPv6")!="0"):raise ValueError("Disable LAN IPv6 advertisements and select a non-IPv6-only WAN mode")
    if out.get("wwanEnabled")=="1" and (not out.get("wwanSsid") or not out.get("wwanRadio") or out.get("networkRole") in ("side","ap")):raise ValueError("WWAN requires a radio, SSID and router mode")
    if out.get("wwanEnabled")!="1" and (out.get("wwanSsid") or out.get("wwanRadio")):raise ValueError("Enable WWAN before setting radio or SSID")
    if value:=raw.get("wwanPsk"):
        if not re.fullmatch(r"[a-f0-9]{64}",value):raise ValueError("Invalid WWAN key")
        out["wwanPsk"]=value
    if out.get("lanGateway") and out.get("networkRole") not in ("side","ap"):
        if not out.get("lanIp"):raise ValueError("LAN gateway requires a static LAN address")
        n=ipaddress.IPv4Network(f"{out['lanIp']}/{out['lanPrefix']}",strict=False);g=ipaddress.IPv4Address(out["lanGateway"])
        if g not in n or g in (n.network_address,n.broadcast_address,ipaddress.IPv4Address(out["lanIp"])):raise ValueError("LAN gateway must be a distinct host in the LAN subnet")
    if out.get("networkRole") in ("side","ap") and (out.get("wanMode")!="none" or out.get("dhcpEnabled")!="0" or out.get("lanIPv6")!="0"):raise ValueError("Side router and access point use DHCP for the upstream gateway and require WAN, DHCP server and LAN IPv6 advertisements to be off")
    if out.get("wanMode")=="static6":
        if not all(out.get(k) for k in ("wanIPv6","wanIPv6Prefix","wanIPv6Gateway")) or ipv6_unicast(out["wanIPv6"])==ipv6_unicast(out["wanIPv6Gateway"]):raise ValueError("Static IPv6 requires address, prefix and distinct gateway")
    elif any(out.get(k) for k in ("wanIPv6","wanIPv6Prefix","wanIPv6Gateway")):raise ValueError("Select Static IPv6 before entering IPv6 addresses")
    if out.get("wanMode")!="pppoe" and (out.get("wanUsername") or out.get("wanPassword")):raise ValueError("PPPoE credentials require PPPoE")
    if out.get("wifiLayout")=="split" and (not out.get("wifiSsid") or len(out["wifiSsid"].encode("utf8"))>29):raise ValueError("Split Wi-Fi base SSID must fit within 29 UTF-8 bytes")
    if out.get("wanMode")=="static":
        if not all(out.get(k) for k in ("wanIp","wanPrefix","wanGateway")):raise ValueError("Static WAN requires IP, subnet and gateway")
        ip=ipaddress.IPv4Address(out["wanIp"]);gw=ipaddress.IPv4Address(out["wanGateway"]);net=ipaddress.IPv4Network(f"{ip}/{out['wanPrefix']}",strict=False)
        if ip in (net.network_address,net.broadcast_address) or gw not in net or gw in (net.network_address,net.broadcast_address,ip):raise ValueError("WAN gateway must be a distinct host in the WAN subnet")
        if out.get("lanIp") and net.overlaps(ipaddress.IPv4Network(f"{out['lanIp']}/{out['lanPrefix']}",strict=False)):raise ValueError("LAN and WAN subnets overlap")
    elif any(out.get(k) for k in ("wanIp","wanPrefix","wanGateway")):raise ValueError("Select Static IPv4 WAN before entering addresses")
    if out.get("dhcpStart") or out.get("dhcpLimit"):
        if not all(out.get(k) for k in ("lanIp","dhcpStart","dhcpLimit")):raise ValueError("Custom DHCP pool requires LAN IP, start and count")
        net=ipaddress.IPv4Network(f"{out['lanIp']}/{out['lanPrefix']}",strict=False);router=int(ipaddress.IPv4Address(out['lanIp']))-int(net.network_address);start=int(out['dhcpStart']);end=start+int(out['dhcpLimit'])-1
        if end>=net.num_addresses-1 or start<=router<=end:raise ValueError("DHCP pool overlaps the router or exceeds the LAN subnet")
    if out.get("dhcpEnabled")=="0" and any(out.get(k) for k in ("dhcpStart","dhcpLimit","dhcpLease")):raise ValueError("DHCP pool settings require an enabled DHCP server")
    if out.get("rootfsExpandSize")=="0":out["rootfsAutoExpand"]="0"
    elif out.get("rootfsExpandSize"):
        initial=out.get("rootfsSize",CONFIG["x86RootfsSize"])
        if not 256<=int(initial)<=1024 or out.get("rootfsAutoExpand","1")!="1":raise ValueError("Invalid initial rootfs for expansion")
        if out["rootfsExpandSize"]!="auto" and int(out["rootfsExpandSize"])<int(initial):raise ValueError("Expansion target cannot be smaller than initial rootfs")
        out.update(rootfsSize=initial,rootfsAutoExpand="1")
    if out.get("additionalNetworks"):
        if not out.get("lanIp"):raise ValueError("Additional interfaces require a configured main LAN")
        out["additionalNetworks"]=validate_additional_networks(out["additionalNetworks"],out)
    else:out.pop("additionalNetworks",None)
    if out.get("lanDhcpv6")=="1" and out.get("lanIPv6")!="1":raise ValueError("LAN DHCPv6 requires router advertisements")
    if out.get("lanIPv6")!="1" and any(out.get(k) for k in ("lanRaFlags","lanRaSlaac","lanRaDns","lanRaLifetime","lanRaPreference","lanDhcpv6Assignall","lanDns6")):raise ValueError("Advanced IPv6 options require router advertisements")
    if out.get("lanRaFlags") in ("managed-config","other-config") and out.get("lanDhcpv6")!="1" or out.get("lanRaFlags")=="none" and out.get("lanDhcpv6")=="1":raise ValueError("RA flags conflict with DHCPv6 mode")
    if out.get("lanDhcpv6Assignall") and out.get("lanDhcpv6")!="1":raise ValueError("DHCPv6 address assignment requires DHCPv6 server")
    if out.get("dhcpDns") and out.get("dhcpEnabled")!="1":raise ValueError("DHCPv4 DNS requires enabled DHCPv4 server")
    if out.get("hotspots"):out["hotspots"]=validate_hotspots(out["hotspots"],out)
    else:out.pop("hotspots",None)
    if raw.get("hotspotKeys"):out["hotspotKeys"]=validate_hotspot_keys(raw["hotspotKeys"],out)
    if raw.get("extraWanCredentials"):out["extraWanCredentials"]=validate_extra_wan_credentials(raw["extraWanCredentials"],out)
    return out

def validate_target_settings(settings,source,target):
    if settings.get("additionalNetworks") and settings.get("portLayout") in ("swap","eth0"):raise ValueError("Port reassignment cannot be combined with additional interfaces")
    if settings.get("hotspots") and source not in ("openwrt","immortalwrt","kwrt"):raise ValueError("Hotspots require a native firmware build")
    if settings.get("additionalNetworks") and (target!="x86/64" or source not in ("openwrt","immortalwrt","kwrt") or settings.get("networkRole") in ("side","ap")):raise ValueError("Additional interfaces require x86/64 and Main router mode")
    if settings.get("portLayout") in ("swap","eth0") and (target!="x86/64" or source not in ("openwrt","immortalwrt","kwrt")):raise ValueError("Ethernet port assignment is limited to x86/64")
    if (settings.get("rootfsSize") or settings.get("rootfsAutoExpand")=="1" or settings.get("rootfsExpandSize")) and (target!="x86/64" or source not in ("openwrt","immortalwrt","kwrt")):raise ValueError("Rootfs resize is limited to native x86/64 builds")
    return settings

def validate_build_credentials(settings):
    if any(r["proto"]=="pppoe" for r in json.loads(settings.get("additionalNetworks","[]"))) and not settings.get("extraWanCredentials"):raise ValueError("Enter PPPoE credentials for each WAN")
    if any(r.get("encryption")!="none" for r in json.loads(settings.get("hotspots","[]"))) and not settings.get("hotspotKeys"):raise ValueError("Enter a password for each hotspot")
    if (settings.get("wwanEnabled")=="1")!=bool(settings.get("wwanPsk")):raise ValueError("WWAN requires its WPA2 key")
    if settings.get("wanMode")=="pppoe" and not (settings.get("wanUsername") and settings.get("wanPassword")):raise ValueError("Enter PPPoE username and password")
    active=bool(settings.get("wifiEncryption"))
    psk=active and settings.get("wifiEncryption")=="psk2"
    sae=active and settings.get("wifiEncryption") in ("sae","sae-mixed")
    split=settings.get("wifiLayout")=="split"
    keys=settings.get("wifiPsk2g") and settings.get("wifiPsk5g") if split else settings.get("wifiPsk")
    if settings.get("wifiEnabled")=="1" and not (active and settings.get("wifiSsid")):raise ValueError("Set Wi-Fi security and SSID")
    if psk and (not settings.get("wifiSsid") or ((settings.get("wifiEnabled")!="0" or any(settings.get(k) for k in ("wifiPsk","wifiPsk2g","wifiPsk5g"))) and not keys)):raise ValueError("WPA2 requires a Wi-Fi password and SSID")
    if sae and (not settings.get("wifiSsid") or settings.get("wifiEnabled")!="0" and not settings.get("wifiPassphrase")):raise ValueError("WPA3 requires a Wi-Fi passphrase and SSID")
    if (not psk and any(settings.get(k) for k in ("wifiPsk","wifiPsk2g","wifiPsk5g"))) or (not sae and settings.get("wifiPassphrase")):raise ValueError("Wi-Fi credentials do not match selected security")
    if (settings.get("wifiPsk") if split else settings.get("wifiPsk2g") or settings.get("wifiPsk5g")):raise ValueError("Wi-Fi keys do not match access point layout")
    if settings.get("cloudflaredToken") and settings.get("serviceCloudflared")!="1":raise ValueError("Cloudflared token requires enabled service")
    return settings

def validate_feature_packages(settings,selected):
    from package_policy import webserver_mode,is_luci
    if settings.get("wifiEnabled")=="1" and not any(re.fullmatch(r"(?:hostapd|wpad)(?:-mini|-basic|-mesh)?(?:-(?:mbedtls|openssl|wolfssl))?",p) for p in selected):raise ValueError("Enabled Wi-Fi requires a compatible hostapd or wpad package")
    if settings.get("dhcpEnabled")=="1" and not any(re.match(r"^dnsmasq(?:-|$)",p) for p in selected):raise ValueError("Enabled LAN DHCP requires dnsmasq")
    if settings.get("lanIPv6")=="1" and not {"odhcpd","odhcpd-ipv6only"}.intersection(selected):raise ValueError("Enabled LAN IPv6 requires odhcpd")
    if (settings.get("sshPort") or settings.get("sshKey")) and "dropbear" not in selected:raise ValueError("SSH settings require dropbear")
    if settings.get("hotspots") and not any(re.fullmatch(r"(?:hostapd|wpad)(?:-mini|-basic|-mesh)?(?:-(?:mbedtls|openssl|wolfssl))?",p) for p in selected):raise ValueError("Hotspots require a compatible hostapd or wpad package")
    if settings.get("additionalNetworks"):
        for r in json.loads(settings["additionalNetworks"]):
            required={"pppoe":("ppp","ppp-mod-pppoe"),"dhcpv6":("odhcp6c",)}.get(r["proto"],())
            if r.get("ipv6Mode")=="dhcpv6":required+=("odhcp6c",)
            for package in required:
                if package not in selected:raise ValueError("WAN protocol requires "+package)
        if any(r["role"]=="lan" and r.get("ra")=="1" for r in json.loads(settings["additionalNetworks"])) and not {"odhcpd","odhcpd-ipv6only"}.intersection(selected):raise ValueError("Additional LAN IPv6 requires odhcpd")
        if not {"firewall4","firewall"}.intersection(selected):raise ValueError("Additional interfaces require a firewall package")
        if any(r["role"]=="lan" and r["dhcp"]=="1" for r in json.loads(settings["additionalNetworks"])) and not any(re.match(r"^dnsmasq(?:-|$)",p) for p in selected):raise ValueError("Additional LAN DHCP requires dnsmasq")
    if settings.get("wwanEnabled")=="1" and not set(CONFIG["wwanProviders"]).intersection(selected):raise ValueError("WWAN requires a WPA supplicant package")
    for key,names in CONFIG.get("packageBundles",{}).items():
        if settings.get(key)=="1" and not set(names)<=selected:raise ValueError("Required packages for "+CONFIG["fields"][key]["label"]+": "+", ".join(names))
    if settings.get("rootfsAutoExpand")=="1" and not {"parted","partx-utils","resize2fs"}<=selected:raise ValueError("RootFS expansion requires parted, partx-utils and resize2fs")
    if (settings.get("wifiEncryption") in ("sae","sae-mixed") or any(r.get("encryption") in ("sae","sae-mixed") for r in json.loads(settings.get("hotspots","[]")))) and not any(re.fullmatch(r"(?:wpad|hostapd)(?:-basic|-mesh)?-(?:mbedtls|openssl|wolfssl)",p) for p in selected):raise ValueError("WPA3 requires a SAE-capable wpad or hostapd package")
    for package in {"pppoe":("ppp","ppp-mod-pppoe"),"dhcpv6":("odhcp6c",)}.get(settings.get("wanMode"),()):
        if package not in selected:raise ValueError("WAN protocol requires "+package)
    mode=webserver_mode(selected) if any(is_luci(p) for p in selected) else ""
    if settings.get("rootPasswordHash") and not mode:raise ValueError("Web password requires LuCI")
    if settings.get("webserver") and settings["webserver"]!=mode:raise ValueError("Web server selection does not match the requested packages")
    if mode=="lighttpd" and settings.get("webserver")!="lighttpd":raise ValueError("Select the lighttpd web server explicitly")
    if mode=="lighttpd" and (not {"lighttpd","lighttpd-mod-cgi","lighttpd-mod-access","luci-base","luci-mod-admin-full"}<=selected or any(p.startswith("uhttpd") or p in ("lighttpd-mod-proxy","nginx","nginx-ssl") for p in selected)):raise ValueError("lighttpd requires native LuCI CGI without other web servers")
    if settings.get("httpsRedirect")=="1" and mode in ("nginx","lighttpd"):raise ValueError("HTTPS redirect setting applies only to uHTTPd")
    if settings.get("theme") and settings["theme"] not in selected:raise ValueError("Select the requested LuCI theme package")
    if settings.get("httpsRedirect")=="1":
        ssl="luci-ssl" in selected;openssl="luci-ssl-openssl" in selected
        if not ssl and not openssl:raise ValueError("HTTPS redirect requires luci-ssl or luci-ssl-openssl")
        tls=[p for p in selected if re.fullmatch(r"libustream-(?:mbedtls|openssl|wolfssl)(?:[0-9]+)?",p)]
        if ssl and openssl or ssl and any(not p.startswith("libustream-mbedtls") for p in tls) or openssl and any(not p.startswith("libustream-openssl") for p in tls):raise ValueError("LuCI SSL collection must match the selected TLS backend")
    if settings.get("dnsDnssec")=="1" and "dnsmasq-full" not in selected:raise ValueError("DNSSEC requires dnsmasq-full")
    if settings.get("serviceUpnp")=="1" and not any(re.match(r"^miniupnpd(?:-|$)",p) for p in selected):raise ValueError("Enable UPnP only with its package installed")
    if settings.get("serviceCloudflared")=="1" and "cloudflared" not in selected:raise ValueError("Enable Cloudflared only with its package installed")
    return settings

def set_value(key,value):return "uci -q set "+shlex.quote(key+"="+value)

def lan_ra_commands(section, dhcpv6, advanced=None):
    advanced=advanced or {}
    commands=[set_value(section+".ra","server"),
              set_value(section+".dhcpv6","disabled" if dhcpv6=="0" else "server")]
    if dhcpv6 is not None:
        flags=("managed-config","other-config") if dhcpv6=="1" else ("none",)
        commands.extend([set_value(section+".ra_slaac","1"),
            "uci -q delete "+shlex.quote(section+".ra_flags")+" || true",
            *["uci -q add_list "+shlex.quote(section+".ra_flags="+flag) for flag in flags]])
    selected=advanced.get("raFlags")
    if selected:
        flags=("managed-config","other-config") if selected=="managed-config" else (selected,)
        commands.extend(["uci -q delete "+shlex.quote(section+".ra_flags")+" || true",
            *["uci -q add_list "+shlex.quote(section+".ra_flags="+flag) for flag in flags]])
    for key,uci in (("raSlaac","ra_slaac"),("raDns","ra_dns"),("raLifetime","ra_lifetime"),
                    ("raPreference","ra_preference"),("dhcpv6Assignall","dhcpv6_assignall")):
        if key in advanced and advanced[key]!="":commands.append(set_value(section+"."+uci,advanced[key]))
    if advanced.get("dns6"):
        commands.append("uci -q delete "+shlex.quote(section+".dns")+" || true")
        commands.extend("uci -q add_list "+shlex.quote(section+".dns="+ip) for ip in advanced["dns6"].split())
    return commands

def additional_network_commands(settings):
    """Only use unassigned, existing physical Ethernet ports; never move upstream ports."""
    rows=json.loads(settings["additionalNetworks"])
    credentials=json.loads(settings.get("extraWanCredentials","{}"))
    bridged_ports={r["network"] for r in json.loads(settings.get("hotspots") or "[]") if r.get("network","lan")!="lan"}
    if not rows:return []
    lines=[". /lib/functions.sh","rustwrt_extra_networks() {",
           "  local lan_zone wan_zone lan_count wan_count",
           "  lan_zone=; wan_zone=; lan_count=0; wan_count=0",
           "  rustwrt_find_zones() {",
           '    local name; config_get name "$1" name',
           '    case "$name" in lan) lan_zone="$1"; lan_count=$((lan_count+1));; wan) wan_zone="$1"; wan_count=$((wan_count+1));; esac',
           "  }",
           "  config_load firewall",
           "  config_foreach rustwrt_find_zones zone",
           '  [ "$lan_count" = 1 ] && [ "$wan_count" = 1 ] || return 1',
           '  case "$lan_zone:$wan_zone" in *[!a-zA-Z0-9_:]*) return 1;; esac',
           '  [ "$(uci -q get firewall.$wan_zone.masq || true)" = 1 ] || return 1',
           '  case "$(uci -q get firewall.$wan_zone.input || true)" in REJECT|DROP|reject|drop) ;; *) return 1;; esac',
           '  [ -f /etc/config/network ] && [ -f /etc/config/firewall ] && [ -f /etc/config/dhcp ] || return 1',
           '  [ -z "$(uci -q changes network)" ] && [ -z "$(uci -q changes firewall)" ] && [ -z "$(uci -q changes dhcp)" ] || return 1',
           '  local existing; existing=$(uci -q show network) || return 1']
    if any(r.get("ra")=="1" for r in rows):lines.append("  [ -x /usr/sbin/odhcpd ] || return 1")
    # Check every candidate before making any changes. A single invalid port aborts the whole set.
    for r in rows:
        port=r["port"];name="rw"+r["role"]+port[3:]
        lines.extend([
            '  [ -e /sys/class/net/'+port+'/device ] && [ ! -e /sys/class/net/'+port+'/master ] || return 1',
            '  if printf "%s\n" "$existing" | grep -Eq '+shlex.quote(r"(^|[^[:alnum:]_])"+port+r"([^[:alnum:]_]|$)")+'; then return 1; fi',
            '  ! uci -q get network.'+name+' >/dev/null || return 1',
            '  ! uci -q get dhcp.'+name+' >/dev/null || return 1'])
        if r.get("zone")=="guest":
            # Detect section names as well as existing zone/interface references.
            reserved=r"(^|[^[:alnum:]_])("+name+"|rwg"+port[3:]+r"(_[[:alnum:]_]+)?)([^[:alnum:]_]|$)"
            lines.append("  firewall_state=$(uci -q show firewall) || return 1")
            lines.append('  if printf "%s" "$firewall_state" | grep -Eq '+shlex.quote(reserved)+'; then return 1; fi')
        if port in bridged_ports:
            lines.extend([
                '  ! uci -q get network.'+name+'_bridge >/dev/null || return 1',
                '  [ ! -e /sys/class/net/br-'+name+' ] || return 1',
                '  case "$existing" in *br-'+name+'*) return 1;; esac',
            ])
        if r.get("ipv6Mode"):
            lines.append('  ! uci -q get network.'+name+'v6 >/dev/null || return 1')
    cmds=[]
    def put(k,v):cmds.append("uci -q set "+shlex.quote(k+"="+v))
    if any(r.get("ra")=="1" for r in rows):
        # A main LAN asking for /60 can consume a delegated /62 before the
        # additional LAN gets one. Allow distinct SLAAC /64s on native x86.
        cmds.append('if [ -n "$(uci -q get network.lan.ip6assign || true)" ]; then uci -q set network.lan.ip6assign=64; fi')
    if "wanMetric" not in settings and any(r["role"]=="wan" and r["proto"]!="none" for r in rows) and settings.get("wanMode") in ("dhcp","static","pppoe"):
        lines.append('  [ "$(uci -q get network.wan.proto)" = '+shlex.quote(settings["wanMode"])+' ] || return 1')
        put("network.wan.metric","10")
    for r in rows:
        name="rw"+r["role"]+r["port"][3:];base="network."+name
        device=r["port"]
        if device in bridged_ports:
            bridge=base+"_bridge"
            put(bridge,"device");put(bridge+".name","br-"+name);put(bridge+".type","bridge")
            cmds.append("uci -q add_list "+shlex.quote(bridge+".ports="+device))
            device="br-"+name
        put(base,"interface");put(base+".device",device);put(base+".proto","static" if r["proto"]=="static6" else r["proto"])
        if r.get("mtu"):put(base+".mtu",r["mtu"])
        if r.get("mac"):put(base+".macaddr",r["mac"])
        if r["proto"]=="static":
            put(base+".ipaddr",r["ip"]);put(base+".netmask",CONFIG["netmasks"][r["prefix"]])
        if r["role"]=="lan":
            if r.get("zone")=="guest":
                zone="rwg"+r["port"][3:]
                def section(suffix, kind, **options):
                    section_key="firewall."+zone+suffix
                    put(section_key,kind)
                    for key,value in options.items():put(section_key+"."+key,value)
                section("", "zone", name=zone, network=name, input="REJECT", output="ACCEPT", forward="REJECT")
                section("_wan", "forwarding", src=zone, dest="wan")
                section("_dns", "rule", src=zone, proto="tcp udp", dest_port="53", target="ACCEPT")
                if r["dhcp"]=="1":
                    section("_dhcp", "rule", src=zone, family="ipv4", proto="udp", src_port="68", dest_port="67", target="ACCEPT")
                if r.get("ra")=="1":
                    section("_nd", "rule", src=zone, family="ipv6", proto="icmp", target="ACCEPT")
                    for kind in ("router-solicitation","neighbour-solicitation","neighbour-advertisement"):
                        cmds.append("uci -q add_list firewall."+zone+"_nd.icmp_type="+kind)
                    if r.get("dhcpv6")!="0":
                        section("_dhcp6", "rule", src=zone, family="ipv6", proto="udp", src_port="546", dest_port="547", target="ACCEPT")
            else:
                cmds.append('uci -q add_list "firewall.$lan_zone.network='+name+'"')
            if r["dhcp"]=="1":
                net=ipaddress.IPv4Network(f"{r['ip']}/{r['prefix']}",strict=False)
                host=int(ipaddress.IPv4Address(r["ip"]))-int(net.network_address)
                lo,hi=max([(1,host-1),(host+1,net.num_addresses-2)],key=lambda p:p[1]-p[0])
                put("dhcp."+name,"dhcp");put("dhcp."+name+".interface",name)
                put("dhcp."+name+".start",r.get("dhcpStart",str(lo)));put("dhcp."+name+".limit",r.get("dhcpLimit",str(min(150,hi-lo+1))));put("dhcp."+name+".leasetime",r.get("dhcpLease","12h"))
                if r.get("dns"):cmds.append("uci -q add_list "+shlex.quote("dhcp."+name+".dhcp_option=6,"+",".join(r["dns"].split())))
            if r.get("ra")=="1":
                put(base+".ip6assign","64")
                if r["dhcp"]=="0":
                    put("dhcp."+name,"dhcp");put("dhcp."+name+".interface",name);put("dhcp."+name+".ignore","1");put("dhcp."+name+".dhcpv4","disabled")
                cmds.extend(lan_ra_commands("dhcp."+name,r.get("dhcpv6"),r))
                put("dhcp."+name+".ndp","disabled")
            elif r["dhcp"]=="1":
                for opt in ("ra","dhcpv6","ndp"):put("dhcp."+name+"."+opt,"disabled")
        else:
            if r["proto"]=="none":
                put(base+".auto","0");continue
            put(base+".metric",r["metric"])
            if r.get("defaultRoute"):put(base+".defaultroute",r["defaultRoute"])
            if r["proto"] in ("dhcp","static","pppoe"):put(base+".ipv6","1" if r.get("ipv6Mode") else "0")
            if r["proto"]=="static" and r.get("defaultRoute")!="0":put(base+".gateway",r["gateway"])
            elif r["proto"]=="static6":
                put(base+".ip6addr",r["ip"]+"/"+r["prefix"])
                if r.get("defaultRoute")!="0":put(base+".ip6gw",r["gateway"])
            elif r["proto"]=="dhcpv6":
                put(base+".reqaddress","try");put(base+".reqprefix",r.get("pd","no"))
            elif r["proto"]=="pppoe":
                pair=credentials[r["port"]];put(base+".username",pair["username"]);put(base+".password",pair["password"])
            if r.get("dns"):
                put(base+".peerdns","0")
                for ip in r["dns"].split():cmds.append("uci -q add_list "+shlex.quote(base+".dns="+ip))
            cmds.append('uci -q add_list "firewall.$wan_zone.network='+name+'"')
            if r.get("ipv6Mode"):
                v6=base+"v6"
                put(v6,"interface");put(v6+".proto","dhcpv6")
                put(v6+".device","@"+name if r["proto"]=="pppoe" else r["port"])
                put(v6+".metric",r["metric"])
                if r.get("defaultRoute"):put(v6+".defaultroute",r["defaultRoute"])
                put(v6+".reqaddress","try");put(v6+".reqprefix",r.get("pd","no"))
                if r.get("dns6"):
                    put(v6+".peerdns","0")
                    for ip in r["dns6"].split():cmds.append("uci -q add_list "+shlex.quote(v6+".dns="+ip))
                cmds.append('uci -q add_list "firewall.$wan_zone.network='+name+'v6"')
    lines.append("  if ! {")
    lines.extend("    "+cmd+(" &&" if i<len(cmds)-1 else ";") for i,cmd in enumerate(cmds))
    lines.extend(["  }; then","    uci -q revert network || true; uci -q revert firewall || true; uci -q revert dhcp || true; return 1","  fi",
                  "  uci commit firewall && uci commit dhcp && uci commit network",
                  "}","rustwrt_extra_networks || rustwrt_log 'Additional interfaces skipped: unavailable port, existing configuration or unsupported firewall'"])
    return lines

def hotspot_commands(settings):
    rows=json.loads(settings["hotspots"]);keys=json.loads(settings.get("hotspotKeys","{}"))
    lines=[". /lib/functions.sh","rustwrt_hotspots() {",
           '  [ -f /etc/config/wireless ] && uci -q get network.lan >/dev/null || return 1',
           '  [ -x /usr/sbin/hostapd ] || return 1',
           '  [ -z "$(uci -q changes wireless)" ] || return 1',
           '  local radio wanted_ssid band hwmode blocked',
           '  rustwrt_check_hotspot_iface() {',
           '    local device ssid disabled mode network',
           '    config_get device "$1" device',
           '    config_get ssid "$1" ssid',
           '    [ "$ssid" != "$wanted_ssid" ] || blocked=1',
           '    [ "$device" = "$radio" ] || return 0',
           '    config_get_bool disabled "$1" disabled 0',
           '    [ "$disabled" = 0 ] || return 0',
           '    config_get mode "$1" mode; config_get network "$1" network',
           '    [ "$mode" = ap ] && [ "$network" = lan ] || blocked=1',
           '  }','  config_load wireless']
    cmds=[]
    for r in rows:
        radio=r["radio"];name="rustwrt_"+r["id"]
        target=r.get("network","lan")
        if target!="lan":
            target="rwlan"+target[3:]
            lines.extend([
                '  [ "$(uci -q get network.'+target+' || true)" = interface ] || return 1',
                '  [ "$(uci -q get network.'+target+'.device || true)" = br-'+target+' ] || return 1',
                '  [ "$(uci -q get network.'+target+'_bridge.type || true)" = bridge ] || return 1',
            ])
        lines.extend(['  radio='+radio,'  wanted_ssid='+shlex.quote(r["ssid"]),
                      '  [ "$(uci -q get wireless.$radio)" = wifi-device ] || return 1',
                      '  config_get band "$radio" band; config_get hwmode "$radio" hwmode',
                      '  [ -n "$band" ] || case "$hwmode" in 11g|11b) band=2g;; 11a) band=5g;; esac',
                      '  case "$band" in 2g|5g) ;; *) return 1;; esac',
                      '  ! uci -q get wireless.'+name+' >/dev/null || return 1',
                      '  blocked=0; config_foreach rustwrt_check_hotspot_iface wifi-iface',
                      '  [ "$blocked" = 0 ] || return 1'])
        options=[(name,"wifi-iface"),(name+".device",radio),(name+".mode","ap"),(name+".network",target),(name+".ssid",r["ssid"]),(name+".encryption",r.get("encryption","psk2")),(name+".isolate",r["isolate"]),(name+".hidden",r.get("hidden","0")),(name+".disabled","1" if r.get("enabled")=="0" else "0")]
        if r.get("encryption")!="none":options.append((name+".key",keys[r["id"]]))
        if r.get("encryption") in ("sae","sae-mixed"):options.append((name+".ieee80211w","2" if r["encryption"]=="sae" else "1"))
        if r.get("enabled")!="0":options.append((radio+".disabled","0"))
        for k,v in options:cmds.append("uci -q set "+shlex.quote("wireless."+k+"="+v))
    lines.append("  if ! {")
    lines.extend("    "+cmd+(" &&" if i<len(cmds)-1 else ";") for i,cmd in enumerate(cmds))
    lines.extend(["  }; then","    uci -q revert wireless || true; return 1","  fi",
                  "  uci commit wireless","}","rustwrt_hotspots || rustwrt_log 'Hotspots skipped: missing LAN or incompatible radio, AP provider or existing configuration'"])
    return lines

def overlay_customization(overlay,settings):
    settings=validate_build_credentials(validate_settings(settings))
    # Disabled secured APs can be prepared without a supplied password. Generate fresh
    # secret material per build, never fall back to the ROM key or a common password.
    if settings.get("wifiEnabled")=="0":
        if settings.get("wifiEncryption")=="psk2":
            for key in (("wifiPsk2g","wifiPsk5g") if settings.get("wifiLayout")=="split" else ("wifiPsk",)):
                if not settings.get(key):settings[key]=secrets.token_hex(32)
        elif settings.get("wifiEncryption") in ("sae","sae-mixed") and not settings.get("wifiPassphrase"):settings["wifiPassphrase"]=secrets.token_urlsafe(24)

    if settings.get("rootfsAutoExpand")=="1":
        service=overlay/"etc/init.d/rustwrt-rootfs-expand"
        service.parent.mkdir(parents=True,exist_ok=True)
        service.write_bytes((Path(__file__).parent/"rootfs-expand.sh").read_bytes())
        service.chmod(0o755)
        config=overlay/"etc/rustwrt-rootfs-size"
        config.write_text(settings.get("rootfsExpandSize","auto")+"\n",encoding="ascii")
        config.chmod(0o644)
        link=overlay/"etc/rc.d/S99rustwrt-rootfs-expand"
        link.parent.mkdir(parents=True,exist_ok=True)
        if not link.is_symlink():link.symlink_to("../init.d/rustwrt-rootfs-expand")
    lines=["#!/bin/sh","# RustWRT structured first-boot settings. No arbitrary user script.","set -e",
           'rustwrt_log() {',
           '  if [ ! -S /dev/log ] && [ -w /dev/kmsg ]; then',
           "    printf '<4>rustwrt: %s\\n' \"$1\" > /dev/kmsg || logger -s -t rustwrt \"$1\" || true",
           '  else',
           '    logger -t rustwrt "$1" || true',
           '  fi',
           '}',
           'rustwrt_report_failure() {',
           '  if [ "$1" -ne 0 ]; then rustwrt_log "First-boot settings failed (exit $1)"; fi',
           '}',
           "trap 'rustwrt_report_failure \"$?\"' EXIT"]
    if settings.get("hostname") or settings.get("timezone"):
        lines.append("if uci -q get 'system.@system[0]' >/dev/null; then")
        if host:=settings.get("hostname"):lines.append("  "+set_value("system.@system[0].hostname",host))
        if zone:=settings.get("timezone"):
            lines.extend(["  "+set_value("system.@system[0].zonename",zone),"  "+set_value("system.@system[0].timezone",CONFIG["timezones"][zone])])
        lines.extend(["  uci commit system","fi"])
    if lang:=settings.get("language"):
        lines.append("if uci -q get luci.main >/dev/null; then")
        # LuCI uses underscore codes in its UCI language options, e.g. zh_cn.
        lines.extend(["  "+set_value("luci.main.lang",lang.replace("-","_")),"  uci commit luci","fi"])
    if address:=settings.get("lanIp"):
        subnet=ipaddress.IPv4Network(f"{address}/{settings['lanPrefix']}",strict=False)
        host=int(ipaddress.IPv4Address(address))-int(subnet.network_address)
        last=subnet.num_addresses-2
        # Keep the normal 100-249 pool where it fits. Otherwise choose a contiguous
        # range excluding the router address, network address and broadcast address.
        if settings.get("dhcpStart"):start,limit=int(settings["dhcpStart"]),int(settings["dhcpLimit"])
        elif last>=249 and not 100<=host<=249:start,limit=100,150
        else:
            lo,hi=max([(1,host-1),(host+1,last)],key=lambda r:r[1]-r[0]);start,limit=lo,min(150,hi-lo+1)
        lines.extend(['if [ "$(uci -q get network.lan.proto || true)" = static ]; then',"  "+set_value("network.lan.ipaddr",address),"  "+set_value("network.lan.netmask",CONFIG["netmasks"][settings["lanPrefix"]]),"  uci commit network",'  if [ "$(uci -q get dhcp.lan.interface || true)" = lan ] && { [ "$(uci -q get dhcp.lan.ignore || true)" != 1 ] || [ '+shlex.quote(settings.get('dhcpEnabled',''))+' = 1 ]; }; then',"    "+set_value("dhcp.lan.start",str(start)),"    "+set_value("dhcp.lan.limit",str(limit)),"    uci commit dhcp","  fi","else","  rustwrt_log 'LAN customization skipped: no existing static LAN interface'","fi"])
    def block(condition,commands,config,skip_message=None):
        if not commands:return
        lines.extend(["if "+condition+"; then",*("  "+cmd for cmd in commands),"  uci commit "+config])
        if skip_message:
            lines.extend(["else","  rustwrt_log "+shlex.quote(skip_message)+" || true"])
        lines.append("fi")
    def existing(section,commands,config):block("uci -q get "+shlex.quote(section)+" >/dev/null",commands,config)
    def opts(section,mapping):return [set_value(section+"."+option,settings[key]) for key,option in mapping.items() if key in settings]
    existing("system.@system[0]",opts("system.@system[0]",{"logSize":"log_size"}),"system")
    ntp=['[ "$(uci -q get system.ntp || true)" = timeserver ] || uci -q set system.ntp=timeserver',
         set_value("system.ntp.enabled","1")]
    if settings.get("ntpServers"):
        ntp += ["uci -q delete system.ntp.server || true"]+["uci -q add_list "+shlex.quote("system.ntp.server="+x) for x in settings["ntpServers"].split()]
    else:
        ntp += ['if ! uci -q get system.ntp.server >/dev/null; then',
                '  uci -q add_list system.ntp.server=0.openwrt.pool.ntp.org',
                '  uci -q add_list system.ntp.server=1.openwrt.pool.ntp.org', 'fi']
    block("[ -f /etc/config/system ]",ntp,"system")
    lines.append("[ ! -x /etc/init.d/sysntpd ] || /etc/init.d/sysntpd enable")
    if theme:=settings.get("theme"):
        # Read package-provided theme mapping instead of guessing media path.
        title=theme.removeprefix("luci-theme-")
        lines.extend(["if uci -q get luci.main >/dev/null; then", "  theme_path=$(uci -q show luci.themes | sed -n " + shlex.quote("s/^luci\\.themes\\.[^=]*='\\(\\/luci-static\\/"+title+"\\)'$/\\1/p") + " | head -n 1)","  if [ -n \"$theme_path\" ] && [ -d \"/www$theme_path\" ]; then",'    uci -q set "luci.main.mediaurlbase=$theme_path"',"    uci commit luci","  else","    rustwrt_log 'Requested LuCI theme mapping unavailable; retaining upstream theme'","  fi","fi"])
    existing("network.lan",opts("network.lan",{"lanMtu":"mtu"}),"network")
    if settings.get("networkRole") in ("side","ap"):
        uplink=[
            "uci -q delete network.lan.gateway || true",
            "uci -q delete network.lan.dns || true",
            "lan_uplink_device=$(uci -q get network.lan.device || true)",
            'if [ -n "$lan_uplink_device" ]; then',
            '  lan_uplink_link_option=device',
            'else',
            '  lan_uplink_link_option=ifname',
            '  if [ "$(uci -q get network.lan.type || true)" = bridge ]; then',
            '    lan_uplink_device=br-lan',
            '  else',
            '    lan_uplink_device=$(uci -q get network.lan.ifname || true)',
            '  fi',
            'fi',
            'if [ -n "$lan_uplink_device" ]; then',
            '  uci -q delete network.lan_uplink || true',
            '  uci set network.lan_uplink=interface',
            '  uci set "network.lan_uplink.$lan_uplink_link_option=$lan_uplink_device"',
            '  uci set network.lan_uplink.proto=dhcp',
            '  uci set network.lan_uplink.defaultroute=1',
            '  uci set network.lan_uplink.peerdns=' + ("0" if settings.get("lanDns") else "1"),
            '  uci -q delete network.lan_uplink.dns || true',
        ]
        if settings.get("lanDns"):
            uplink += ["uci -q add_list "+shlex.quote("network.lan_uplink.dns="+x) for x in settings["lanDns"].split()]
        uplink += [
            r'  for zone in $(uci -q show firewall | sed -n "s/^firewall\.\([^=]*\)=zone$/\1/p"); do',
            '    if [ "$(uci -q get "firewall.$zone.name" || true)" = lan ]; then',
            '      uci -q del_list "firewall.$zone.network=lan_uplink" || true',
            '      uci -q add_list "firewall.$zone.network=lan_uplink"',
            '      uci commit firewall',
            '    fi',
            '  done',
            "else",
            "  rustwrt_log 'LAN DHCP uplink skipped: LAN device could not be resolved' || true",
            "fi",
        ]
        block('[ -f /etc/config/network ]',uplink,"network")
    elif settings.get("lanGateway"):
        commands=[set_value("network.lan.gateway",settings["lanGateway"])]
        if settings.get("lanDns"):
            commands+=["uci -q delete network.lan.dns || true"]+["uci -q add_list "+shlex.quote("network.lan.dns="+x) for x in settings["lanDns"].split()]
        block('[ "$(uci -q get network.lan.proto || true)" = static ]',commands,"network")
    wan=opts("network.wan",{"wanMtu":"mtu","wanMac":"macaddr","wanMetric":"metric"})
    mode=settings.get("wanMode")
    if mode:
        wan.append(set_value("network.wan.proto", "none" if mode in ("dhcpv6","static6","none") else mode))
        for option in ("ipaddr","netmask","gateway","username","password","ipv6","reqprefix","ip6addr","ip6gw","ip6prefix","auto"):
            wan.append("uci -q delete network.wan."+option+" || true")
        if mode=="static":wan.extend([set_value("network.wan.ipaddr",settings["wanIp"]),set_value("network.wan.netmask",CONFIG["netmasks"][settings["wanPrefix"]]),set_value("network.wan.gateway",settings["wanGateway"])])
        if mode=="pppoe":wan.extend([set_value("network.wan.username",settings["wanUsername"]),set_value("network.wan.password",settings["wanPassword"]),'if uci -q get network.wan6 >/dev/null; then uci set network.wan.ipv6=1; else uci set network.wan.ipv6=auto; '+set_value("network.wan.reqprefix",settings.get("wanPrefixDelegation","auto"))+"; fi"])
        if mode=="none":wan.append(set_value("network.wan.auto","0"))
    if mode in ("dhcpv6","static6","none") or settings.get("wanDns"):
        wan.extend(["uci -q delete network.wan.dns || true","uci -q delete network.wan.peerdns || true"])
        if mode not in ("dhcpv6","static6","none") and settings.get("wanDns"):
            wan.extend([set_value("network.wan.peerdns","0"),*["uci -q add_list "+shlex.quote("network.wan.dns="+x) for x in settings["wanDns"].split()]])
    if mode and mode not in ("dhcp","static"):
        wan6=["uci -q delete network.wan6."+option+" || true" for option in ("ip6addr","ip6gw","ip6prefix","dns","peerdns","reqprefix","auto")]
        wan6.append(set_value("network.wan6.proto","none" if mode=="none" else "static" if mode=="static6" else "dhcpv6"))
        if mode=="pppoe":wan6.append(set_value("network.wan6.device","@wan"))
        if mode=="none":wan6.append(set_value("network.wan6.auto","0"))
        elif mode=="static6":wan6.extend([set_value("network.wan6.ip6addr",settings["wanIPv6"]+"/"+settings["wanIPv6Prefix"]),set_value("network.wan6.ip6gw",settings["wanIPv6Gateway"])])
        else:wan6.append(set_value("network.wan6.reqprefix",settings.get("wanPrefixDelegation","auto")))
        if mode!="none" and settings.get("ipv6Routing")!="off" and settings.get("wanDns6"):
            wan6.extend([set_value("network.wan6.peerdns","0"),*["uci -q add_list "+shlex.quote("network.wan6.dns="+x) for x in settings["wanDns6"].split()]])
        wan.extend(['if case "$(uci -q get network.wan6.proto || true)" in dhcpv6|static|none) true;; *) false;; esac; then',*('  '+cmd for cmd in wan6),'fi'])
    condition='case "$(uci -q get network.wan.proto || true)" in dhcp|static|pppoe|none) true;; *) false;; esac'
    if mode in ("dhcpv6","static6"):condition+=' && { case "$(uci -q get network.wan6.proto || true)" in dhcpv6|static|none) true;; *) false;; esac; }'
    if wan:
        skip_message="WAN settings skipped: compatible upstream interface missing" if mode and mode!="none" else None
        block(condition,wan,"network",skip_message)
    dhcp=opts("dhcp.lan",{"dhcpLease":"leasetime"})
    if settings.get("dhcpDns"):
        dhcp+=["uci -q delete dhcp.lan.dhcp_option || true",
            *["uci -q add_list "+shlex.quote("dhcp.lan.dhcp_option=6,"+",".join(settings["dhcpDns"].split()))]]
    if "dhcpEnabled" in settings:
        enabled=settings["dhcpEnabled"]=="1"
        dhcp.append(set_value("dhcp.lan.ignore","0" if enabled else "1"))
        if not enabled:
            # dnsmasq uses ignore; odhcpd uses its own DHCPv4 mode, independently of RA.
            dhcp.append(set_value("dhcp.lan.dhcpv4","disabled"))
    if dhcp:block('[ "$(uci -q get dhcp.lan.interface || true)" = lan ]',dhcp,"dhcp")
    existing("dhcp.@dnsmasq[0]",opts("dhcp.@dnsmasq[0]",{"dnsRebind":"rebind_protection","dnsDnssec":"dnssec"}),"dhcp")
    if "lanIPv6" in settings:
        advanced=dict((name,settings.get("lan"+name[0].upper()+name[1:],"")) for name in ("raFlags","raSlaac","raDns","raLifetime","raPreference","dhcpv6Assignall"))
        advanced["dns6"]=settings.get("lanDns6","")
        commands=lan_ra_commands("dhcp.lan",settings.get("lanDhcpv6"),advanced) if settings["lanIPv6"]=="1" else [
            set_value("dhcp.lan."+option,"disabled") for option in ("ra","dhcpv6","ndp")]
        block('[ "$(uci -q get dhcp.lan.interface || true)" = lan ] && [ -x /usr/sbin/odhcpd ]',commands,"dhcp")
    if settings.get("wanMetric") and mode!="none":
        block('case "$(uci -q get network.wan6.proto || true)" in dhcpv6|static) true;; *) false;; esac',[set_value("network.wan6.metric",settings["wanMetric"])],"network")
    if not mode or mode in ("dhcp","static"):
        dns6=opts("network.wan6",{"wanPrefixDelegation":"reqprefix"})
        if settings.get("wanDns6") and settings.get("ipv6Routing")!="off":dns6+=["uci -q delete network.wan6.dns || true",set_value("network.wan6.peerdns","0")]+["uci -q add_list "+shlex.quote("network.wan6.dns="+x) for x in settings["wanDns6"].split()]
        block('[ "$(uci -q get network.wan6.proto || true)" = dhcpv6 ]',dns6,"network")
    if settings.get("ipv6Routing")=="off":
        existing("network.wan6",[set_value("network.wan6.proto","none"),set_value("network.wan6.auto","0")],"network")
        existing("network.wan",[set_value("network.wan.ipv6","0")],"network")
        existing("network.lan",["uci -q delete network.lan.ip6assign || true","uci -q delete network.lan.ip6hint || true"],"network")
    if settings.get("portLayout") in ("swap","eth0"):
        # Only swap a verified one-port Ethernet bridge and a distinct physical WAN.
        # On a complex, VLAN, DSA or unknown layout retain the upstream configuration.
        lines.extend([". /lib/functions.sh","rustwrt_swap_ports() {",
            '  local lan wan wan6 bridge port section count',
            '  lan=$(uci -q get network.lan.device || true)',
            '  wan=$(uci -q get network.wan.device || true)',
            '  wan6=$(uci -q get network.wan6.device || true)',
            '  [ "$lan" = br-lan ] || return 1',
            '  case "$wan" in eth[0-9]|eth[0-9][0-9]) ;; *) return 1;; esac',
            '  [ -z "$wan6" ] || [ "$wan6" = "@wan" ] || [ "$wan6" = "$wan" ] || return 1',
            '  section=; count=0',
            '  rustwrt_find_bridge() {',
            '    local name type',
            '    config_get name "$1" name',
            '    config_get type "$1" type',
            '    [ "$name" = br-lan ] && [ "$type" = bridge ] || return 0',
            '    section="$1"; count=$((count+1))',
            '  }',
            '  config_load network',
            '  config_foreach rustwrt_find_bridge device',
            '  [ "$count" = 1 ] || return 1',
            '  case "$section" in ""|*[!a-zA-Z0-9_]*) return 1;; esac',
            '  port=$(uci -q get "network.$section.ports" || true)',
            '  case "$port" in eth[0-9]|eth[0-9][0-9]) ;; *) return 1;; esac',
            '  [ "$port" != "$wan" ] && [ -e "/sys/class/net/$port" ] && [ -e "/sys/class/net/$wan" ] || return 1'])
        if settings["portLayout"]=="eth0":lines.extend(['  [ "$wan" != eth0 ] || return 0','  [ "$port" = eth0 ] || return 1'])
        lines.extend(['  if ! { uci -q del_list "network.$section.ports=$port" && uci -q add_list "network.$section.ports=$wan" && uci -q set "network.wan.device=$port" && { [ "$wan6" != "$wan" ] || uci -q set "network.wan6.device=$port"; } && uci commit network; }; then',
            '    uci -q revert network || true; return 1',
            '  fi','  return 0','}',
            'rustwrt_swap_ports || rustwrt_log "Port assignment skipped: unsupported or missing physical Ethernet layout"'])
    if any(settings.get(k) for k in ("wifiCountry","wifiSsid","wifiEnabled","wifiEncryption","wifiHidden","wifiIsolate","wifiChannel2g","wifiChannel5g")):
        lines.extend(["if [ -f /etc/config/wireless ]; then", "  . /lib/functions.sh", "  config_load wireless"])
        if country:=settings.get("wifiCountry"):
            lines.extend(["  rustwrt_radio() {",'    uci -q set "wireless.$1.country='+country+'"',"  }","  config_foreach rustwrt_radio wifi-device"])
        if settings.get("wifiEnabled")=="1":
            # Enabling a disabled shared radio must not activate unrelated APs or stations.
            lines.extend(['  rustwrt_check_radio() {','    local other_device other_mode other_network other_disabled','    config_get other_device "$1" device','    [ "$other_device" = "$radio_device" ] || return 0','    config_get_bool other_disabled "$1" disabled 0','    [ "$other_disabled" = 0 ] || return 0','    config_get other_mode "$1" mode','    config_get other_network "$1" network','    [ "$other_mode" = ap ] && [ "$other_network" = lan ] || radio_blocked=1','  }'])
        lines.extend(["  rustwrt_ap() {",'    local mode network device band hwmode','    config_get mode "$1" mode','    config_get network "$1" network','    [ "$mode" = ap ] && [ "$network" = lan ] || return 0','    config_get device "$1" device','    config_get band "$device" band','    config_get hwmode "$device" hwmode','    [ -n "$band" ] || case "$hwmode" in 11g|11b) band=2g;; 11a) band=5g;; esac'])
        if settings.get("wifiEnabled")=="0":lines.append('    uci -q set "wireless.$1.disabled=1"')
        encryption=settings.get("wifiEncryption")
        if encryption:
            allowed="2g|5g|6g" if encryption=="sae" else "2g|5g"
            if settings.get("wifiEnabled")=="0" and encryption!="sae":
                ssid6=settings.get("wifiSsid", "RustWRT")+("-6G" if settings.get("wifiLayout")=="split" else "")
                lines.extend(['    if [ "$band" = 6g ]; then','      uci -q set "wireless.$1.ssid="'+shlex.quote(ssid6),'      uci -q set "wireless.$1.encryption=sae"','      uci -q set "wireless.$1.ieee80211w=2"','      uci -q set "wireless.$1.key='+secrets.token_urlsafe(24)+'"','      return 0','    fi'])
            if settings.get("wifiEnabled")=="1" and encryption!="sae":lines.append('    if [ "$band" = 6g ]; then uci -q set "wireless.$1.disabled=1"; rustwrt_log "6 GHz LAN AP disabled: selected security is incompatible"; return 0; fi')
            lines.append('    case "$band" in '+allowed+') ;; *) return 0;; esac')
        if ssid:=settings.get("wifiSsid"):
            if settings.get("wifiLayout")=="split":
                lines.extend(['    case "$band" in','      2g) uci -q set "wireless.$1.ssid="'+shlex.quote(ssid+"-2G")+';;','      5g) uci -q set "wireless.$1.ssid="'+shlex.quote(ssid+"-5G")+';;','      6g) uci -q set "wireless.$1.ssid="'+shlex.quote(ssid+"-6G")+';;','    esac'])
            else:lines.append('    uci -q set "wireless.$1.ssid="'+shlex.quote(ssid))
        for key,option in (("wifiHidden","hidden"),("wifiIsolate","isolate")):
            if key in settings:lines.append('    uci -q set "wireless.$1.'+option+'='+settings[key]+'"')
        if encryption=="psk2":
            lines.append('    uci -q set "wireless.$1.encryption=psk2"')
            if settings.get("wifiLayout")=="split":lines.extend(['    case "$band" in','      2g) uci -q set "wireless.$1.key='+settings["wifiPsk2g"]+'";;','      5g) uci -q set "wireless.$1.key='+settings["wifiPsk5g"]+'";;','    esac'])
            else:lines.append('    uci -q set "wireless.$1.key='+settings["wifiPsk"]+'"')
            lines.append('    uci -q delete "wireless.$1.ieee80211w" || true')
        elif encryption in ("sae","sae-mixed"):
            lines.extend(['    uci -q set "wireless.$1.encryption='+encryption+'"','    uci -q set "wireless.$1.key="'+shlex.quote(settings["wifiPassphrase"]),'    uci -q set "wireless.$1.ieee80211w='+('2' if encryption=="sae" else '1')+'"'])
        elif encryption=="none":
            lines.extend(['    uci -q set "wireless.$1.encryption=none"','    uci -q delete "wireless.$1.key" || true','    uci -q delete "wireless.$1.ieee80211w" || true'])
        for key,band in (("wifiChannel2g","2g"),("wifiChannel5g","5g")):
            if key in settings:lines.append('    if [ "$band" = '+band+' ] && [ -n "$device" ]; then uci -q set "wireless.$device.channel='+settings[key]+'"; fi')
        if settings.get("wifiEnabled")=="1":lines.extend(['    local radio_device="$device" radio_blocked=0 radio_disabled','    [ -n "$radio_device" ] || return 0','    config_get_bool radio_disabled "$radio_device" disabled 0','    if [ "$radio_disabled" = 1 ]; then','      config_foreach rustwrt_check_radio wifi-iface','      if [ "$radio_blocked" = 1 ]; then rustwrt_log "LAN AP enable skipped: shared radio has unrelated enabled interfaces"; return 0; fi','    fi','    uci -q set "wireless.$1.disabled=0"','    uci -q set "wireless.$device.disabled=0"'])
        lines.extend(["  }","  config_foreach rustwrt_ap wifi-iface","  uci commit wireless","fi"])
    if password_hash:=settings.get("rootPasswordHash"):
        # Replace only root's hash, preserving account metadata; no plaintext or passwd prompt.
        lines.extend(['if [ -f /etc/shadow ] && [ -x /www/cgi-bin/luci ]; then', '  shadow_tmp=$(mktemp /etc/.rustwrt-shadow.XXXXXX)', '  if awk -F: -v OFS=: -v hash='+shlex.quote(password_hash)+" '$1 == \"root\" { $2=hash; found=1 } { print } END { if (!found) exit 1 }' /etc/shadow > \"$shadow_tmp\"; then", '    chmod 600 "$shadow_tmp"', '    chown 0:0 "$shadow_tmp"', '    mv -f "$shadow_tmp" /etc/shadow', '  else', '    rm -f "$shadow_tmp"', '    exit 1', '  fi', 'fi'])
    existing("dropbear.@dropbear[0]",opts("dropbear.@dropbear[0]",{"sshPort":"Port"}),"dropbear")
    if key:=settings.get("sshKey"):
        quoted=shlex.quote(key)
        lines.extend(["if [ -x /usr/sbin/dropbear ]; then","  mkdir -p /etc/dropbear","  touch /etc/dropbear/authorized_keys","  chmod 600 /etc/dropbear/authorized_keys","  grep -Fqx -- "+quoted+" /etc/dropbear/authorized_keys || printf '%s\\n' "+quoted+" >> /etc/dropbear/authorized_keys","fi"])
    block('uci -q get uhttpd.main >/dev/null && [ -x /usr/sbin/uhttpd ] && [ -n "$(uci -q get uhttpd.main.listen_https || true)" ]',opts("uhttpd.main",{"httpsRedirect":"redirect_https"}),"uhttpd")
    if "flowOffload" in settings:
        commands=opts("firewall.@defaults[0]",{"flowOffload":"flow_offloading"})
        if settings["flowOffload"]=="0":commands.append(set_value("firewall.@defaults[0].flow_offloading_hw","0"))
        block('[ -x /sbin/fw4 ] && uci -q get "firewall.@defaults[0]" >/dev/null',commands,"firewall")
    existing("network.globals",opts("network.globals",{"packetSteering":"packet_steering"}),"network")
    if "serviceCloudflared" in settings:
        commands=["uci set cloudflared.config.enabled="+settings["serviceCloudflared"]]
        if token:=settings.get("cloudflaredToken"):
            commands.extend([set_value("cloudflared.config.token",token),"chmod 600 /etc/config/cloudflared"])
        existing("cloudflared.config",commands,"cloudflared")
    for key,service in (("serviceUpnp","miniupnpd"),("serviceCloudflared","cloudflared")):
        if key in settings:lines.extend(["if [ -x /etc/init.d/"+service+" ]; then","  /etc/init.d/"+service+(" enable" if settings[key]=="1" else " disable"),"fi"])
    if settings.get("webserver")=="lighttpd":
        # Use LuCI's upstream CGI dispatcher and its built-in ACL-checked admin/ubus endpoint.
        # LuCI and cgi-io require privileged management access, as with native uHTTPd.
        conf=overlay/"etc/lighttpd/lighttpd.conf"
        conf.parent.mkdir(parents=True,exist_ok=True)
        conf.write_text("""# RustWRT native LuCI CGI (experimental)
server.modules = ( "mod_access", "mod_cgi" )
server.document-root = "/www/"
server.bind = "0.0.0.0"
server.port = 80
server.upload-dirs = ( "/tmp" )
server.errorlog = "/var/log/lighttpd/error.log"
server.pid-file = "/var/run/lighttpd.pid"
server.follow-symlink = "disable"
index-file.names = ( "index.html" )
include "/etc/lighttpd/mime.conf"
$SERVER["socket"] == "[::]:80" { server.use-ipv6 = "enable" }
# Execute only the upstream LuCI dispatcher and cgi-io endpoints. Never expose CGI source.
$HTTP["url"] =~ "^/cgi-bin/(luci(/|$)|cgi-(backup|download|upload|exec)$)" {
    server.follow-symlink = "enable"
    cgi.assign = ( "/cgi-bin/luci" => "", "/cgi-bin/cgi-backup" => "", "/cgi-bin/cgi-download" => "", "/cgi-bin/cgi-upload" => "", "/cgi-bin/cgi-exec" => "" )
    cgi.execute-x-only = "enable"
} else $HTTP["url"] !~ "^/($|index[.]html$|luci-static/)" {
    url.access-deny = ( "" )
}
""",encoding="utf8")
        lines.extend(['if [ -x /usr/sbin/lighttpd ] && [ -x /www/cgi-bin/luci ] && uci -q get luci.main >/dev/null && /usr/sbin/lighttpd -t -f /etc/lighttpd/lighttpd.conf >/dev/null 2>&1; then',
            "  uci -q set luci.main.ubuspath=/cgi-bin/luci/admin/ubus", "  uci commit luci", "  rm -f /tmp/luci-indexcache* /tmp/luci-modulecache/*", "  /etc/init.d/lighttpd enable", "else", "  [ ! -x /etc/init.d/lighttpd ] || /etc/init.d/lighttpd disable", "  rustwrt_log 'Native lighttpd configuration failed; use SSH to recover'", "fi"])
    if settings.get("wwanEnabled")=="1":
        radio=settings["wwanRadio"]
        lines.extend([". /lib/functions.sh","rustwrt_wwan() {",
            '  [ "$(uci -q get wireless.'+radio+' || true)" = wifi-device ] || return 1',
            '  [ -x /usr/sbin/wpa_supplicant ] || return 1',
            '  ! uci -q get network.wwan >/dev/null || return 1',
            '  ! uci -q get wireless.rustwrt_wwan >/dev/null || return 1',
            '  local zone count; zone=; count=0',
            '  rustwrt_find_wan_zone() {',
            '    local name; config_get name "$1" name',
            '    [ "$name" = wan ] || return 0',
            '    zone="$1"; count=$((count+1))',
            '  }',
            '  config_load firewall',
            '  config_foreach rustwrt_find_wan_zone zone',
            '  [ "$count" = 1 ] || return 1',
            '  case "$zone" in ""|*[!a-zA-Z0-9_]*) return 1;; esac',
            '  case "$(uci -q get firewall.$zone.input || true)" in REJECT|DROP|reject|drop) ;; *) return 1;; esac',
            '  [ "$(uci -q get firewall.$zone.masq || true)" = 1 ] || return 1',
            '  # Configure a routed DHCP client, never bridge upstream Wi-Fi to LAN.',

            '  if ! { uci -q set network.wwan=interface &&',
            '    uci -q set network.wwan.proto=dhcp &&',
            '    uci -q set network.wwan.metric=20 &&',
            '    uci -q set wireless.rustwrt_wwan=wifi-iface &&',
            '    '+set_value("wireless.rustwrt_wwan.device",radio)+' &&',
            '    uci -q set wireless.rustwrt_wwan.mode=sta &&',
            '    uci -q set wireless.rustwrt_wwan.network=wwan &&',
            '    '+set_value("wireless.rustwrt_wwan.ssid",settings["wwanSsid"])+' &&',
            '    uci -q set wireless.rustwrt_wwan.encryption=psk2 &&',
            '    '+set_value("wireless.rustwrt_wwan.key",settings["wwanPsk"])+' &&',
            '    uci -q set wireless.'+radio+'.disabled=0 &&',
            '    uci -q add_list "firewall.$zone.network=wwan"; }; then',
            '    uci -q revert network; uci -q revert wireless; uci -q revert firewall; return 1',
            '  fi','  uci commit firewall && uci commit network && uci commit wireless',
            '}','rustwrt_wwan || rustwrt_log "WWAN skipped: required radio, supplicant or WAN firewall zone unavailable"'])
    if settings.get("additionalNetworks"):lines.extend(additional_network_commands(settings))
    if settings.get("hotspots"):lines.extend(hotspot_commands(settings))
    lines.append("exit 0")
    path=overlay/"etc/uci-defaults/99-z-rustwrt-customization";path.parent.mkdir(parents=True,exist_ok=True);path.write_text("\n".join(lines)+"\n",encoding="utf8");path.chmod(0o700 if settings.get("wifiEnabled")=="0" and settings.get("wifiEncryption") or any(settings.get(k) for k in ("rootPasswordHash","wifiPsk","wifiPsk2g","wifiPsk5g","wanUsername","wanPassword","wifiPassphrase","cloudflaredToken","wwanPsk","hotspotKeys","extraWanCredentials")) else 0o755)
    return path
