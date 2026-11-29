"""Install the pinned RustWRT public keys and matching signed feed into ImageBuilder and firmware."""
import base64, gzip, hashlib, json, re, subprocess
from pathlib import Path
from urllib.request import Request,urlopen
from urllib.parse import urlsplit

ROOT=Path(__file__).resolve().parents[1]
def read_config():
    c=json.loads((ROOT/"config/rustwrt-feed.json").read_text(encoding="utf-8"))
    key=base64.b64decode(c["opkgPublicKey"].strip().splitlines()[-1],validate=True)
    if len(key)!=42 or key[:2]!=b"Ed" or key[2:10].hex()!=c["opkgFingerprint"]:raise ValueError("Invalid pinned RustWRT usign key")
    if c["base"]!="https://rustwrt.pages.dev":raise ValueError("Invalid RustWRT origin")
    return c

def normalize_kwrt_repositories(text,version,arch):
    # Kwrt distributes ImageBuilders with server-local paths. Translate only
    # the exact release/architecture paths; keep the local ImageBuilder feed.
    if version!="25.12" or not re.fullmatch(r"[A-Za-z0-9_+-]+",arch):raise ValueError("Invalid Kwrt repository target")
    prefix="file://www/wwwroot/dl.openwrt.ai/releases/"+version+"/"
    remote="https://dl.openwrt.ai/releases/"+version+"/"
    lines=[]
    for line in text.splitlines():
        m=re.fullmatch(r"(\s*src(?:/gz)?\s+)([A-Za-z0-9_-]+)(\s+)(\S+)(\s*)",line)
        if m:
            url=m[4]
            if url.startswith(prefix):
                path=url[len(prefix):]
                valid=re.fullmatch(r"targets/[A-Za-z0-9_.+-]+/[A-Za-z0-9_.+-]+/[A-Za-z0-9_.+-]+",path) or re.fullmatch(r"packages/"+re.escape(arch)+r"/[A-Za-z0-9_-]+",path)
                if not valid or any(x in (".","..") for x in path.split("/")):raise ValueError("Invalid Kwrt repository path")
                line=m[1]+m[2]+m[3]+remote+path+m[5]
            elif url.startswith("file:") and url!="file:packages":raise ValueError("Unexpected Kwrt local repository")
        lines.append(line)
    return "\n".join(lines)+"\n"

def feed_spec(source,version,arch,repo_text,group="rustwrt"):
    if group not in ("rustwrt","thirdparty"):raise ValueError("Invalid feed group")
    if source not in ("openwrt","immortalwrt","kwrt"):return None
    if source=="kwrt" and (version!="25.12" or group!="rustwrt"):raise ValueError("Unsupported Kwrt RustWRT feed")
    if (source!="kwrt" and not re.fullmatch(r"\d+\.\d+\.\d+",version)) or not re.fullmatch(r"[A-Za-z0-9_+-]+",arch):raise ValueError("Invalid RustWRT target")
    c=read_config()
    # Firmware and native upstream paths retain the exact release. RustWRT
    # generic feeds use the signed major.minor series (no patch-specific fallback).
    branch=".".join(version.split(".")[:2])
    if int(branch.split(".")[0])<24:raise ValueError("Unsupported firmware series")
    root=f'{c["base"]}/releases/{branch}/packages/{arch}/{group}/'
    if re.search(r"(?m)^\s*src/gz\s+",repo_text) or (source=="kwrt" and re.search(r"(?m)^\s*src\s+kwrt_[A-Za-z0-9_-]+\s+",repo_text)):
        return {"format":"ipk","root":root,"entry":"src/gz "+("rustwrt" if group=="rustwrt" else "rustwrt_thirdparty")+" "+root.rstrip("/"),"index":"Packages.gz","keyName":c["opkgFingerprint"],"key":c["opkgPublicKey"],"keyDir":"etc/opkg/keys","repoPath":"etc/opkg/customfeeds.conf"}
    if source=="kwrt":raise ValueError("Kwrt requires native IPK repositories")
    if re.search(r"(?m)^https://\S+/packages\.adb\s*$",repo_text):
        return {"format":"apk","root":root,"entry":root+"packages.adb","index":"packages.adb","keyName":"rustwrt.rsa.pub","key":c["apkPublicKey"],"keyDir":"etc/apk/keys","repoPath":"etc/apk/repositories.d/customfeeds.list"}
    raise ValueError("Unsupported ImageBuilder repository format")

def fetch_index(url,max_bytes=16*1024*1024):
    with urlopen(Request(url,headers={"User-Agent":"RustWRT-Firmware-Selector"}),timeout=60) as response:
        final=urlsplit(response.url)
        if final.scheme!="https" or final.hostname not in ("rustwrt.pages.dev","github.com","release-assets.githubusercontent.com","objects.githubusercontent.com"):raise ValueError("Untrusted feed redirect")
        data=response.read(max_bytes+1)
        if not data or len(data)>max_bytes:raise ValueError("Invalid feed index size")
        return data

def write_text(path,content):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(content,encoding="utf-8")

def configure(folder,overlay,source,version,arch,group="rustwrt"):
    repositories=folder/"repositories.conf"
    if not repositories.is_file():repositories=folder/"repositories"
    text=repositories.read_text(encoding="utf-8")
    if source=="kwrt":text=normalize_kwrt_repositories(text,version,arch)
    spec=feed_spec(source,version,arch,text,group)
    if spec is None:return None
    keys=folder/"keys";keys.mkdir(exist_ok=True)
    key=keys/spec["keyName"];write_text(key,spec["key"])
    index=fetch_index(spec["root"]+spec["index"])
    check=overlay.parent/("rustwrt-index-"+group);check.mkdir()
    if spec["format"]=="ipk":
        plain=check/"Packages";plain.write_bytes(gzip.decompress(index))
        signature=check/"Packages.sig";signature.write_bytes(fetch_index(spec["root"]+"Packages.sig",4096))
        usign=folder/"staging_dir/host/bin/usign"
        if not usign.is_file():raise ValueError("ImageBuilder usign unavailable")
        subprocess.run([str(usign),"-V","-m",str(plain),"-p",str(key),"-x",str(signature)],check=True)
    else:
        adb=check/"packages.adb";adb.write_bytes(index)
        apk=folder/"staging_dir/host/bin/apk"
        if not apk.is_file():raise ValueError("ImageBuilder apk unavailable")
        subprocess.run([str(apk),"--keys-dir",str(keys),"verify",str(adb)],check=True)
    write_text(repositories,text.rstrip()+"\n"+spec["entry"]+"\n")
    write_text(overlay/spec["keyDir"]/spec["keyName"],spec["key"])
    repo_file=overlay/spec["repoPath"]
    existing=repo_file.read_text(encoding="utf-8") if repo_file.exists() else ""
    write_text(repo_file,existing.rstrip()+"\n"+spec["entry"]+"\n" if existing else spec["entry"]+"\n")
    result={"format":spec["format"],"url":spec["root"],"indexSha256":hashlib.sha256(index).hexdigest(),"keySha256":hashlib.sha256(spec["key"].encode()).hexdigest()}
    print("Verified RustWRT feed:",result,flush=True)
    return result
