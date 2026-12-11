"""Validate a trusted stable-release build request and run upstream ImageBuilder."""
import argparse, hashlib, json, os, re, shutil, subprocess, tempfile, time
from pathlib import Path
from urllib.request import Request,urlopen
from urllib.parse import urlsplit
from catalog import load_config,get,safe,supported_version
from rustwrt_feed import configure
from pkgmgr_defaults import with_pkgmgr_defaults,validate_pkgmgr_selection
from package_policy import validate_selection,profile_policy_defaults
from branding import overlay_branding,export_images
from kwrt_ext4 import enable_kwrt_ext4,require_ext4_images
from image_selection import validate_image_types,build_groups,set_config,image_kind,validate_generated,native_types,uses_ext4,convert_virtual_disks,retain_profile_images,retain_profile_files
from customization import validate_settings,validate_target_settings,validate_feature_packages,overlay_customization,validate_build_credentials

PHASE="validation"

def phase(value):
    global PHASE
    PHASE=value
    print("RUSTWRT_PHASE:"+value,flush=True)

PKG=re.compile(r"-?[A-Za-z0-9][A-Za-z0-9_.+-]{0,95}\Z")
def validate(source,version,target,profile,packages):
    sources={s["id"]:s for s in load_config()["sources"]}
    if source not in sources or not (version=="25.12" if source=="kwrt" else supported_version(version)) or len(target.split("/"))!=2 or not all(safe(x) for x in target.split("/")) or not safe(profile): raise ValueError("Invalid build target")
    names=packages.split()
    if len(names)>128 or any(not PKG.fullmatch(n) for n in names): raise ValueError("Invalid package list")
    return sources[source]["base"]+"/releases/"+version+"/targets/"+target+"/"," ".join(dict.fromkeys(names))
def validate_kernel_pin(settings,metadata):
    pin=settings.get("nativeKernel")
    if pin and pin!=metadata.get("linux_kernel",{}).get("version"):
        raise ValueError("Native kernel changed; refresh firmware metadata and submit again")

def builder(checksums):
    matches=[]
    for line in checksums.splitlines():
        m=re.fullmatch(r"([a-fA-F0-9]{64})\s+\*?([A-Za-z0-9_.+-]+)",line.strip())
        if m and "imagebuilder-" in m[2] and re.search(r"\.Linux-x86_64\.tar\.(zst|xz)$",m[2]): matches.append((m[2],m[1].lower()))
    if len(matches)!=1: raise ValueError("Exactly one Linux x86-64 ImageBuilder expected")
    return matches[0]
def download(url,path,expected):
    h=hashlib.sha256();size=0;started=time.monotonic();last=0
    print("RUSTWRT_EVENT:download",flush=True)
    with urlopen(Request(url,headers={"User-Agent":"RustWRT-Firmware-Selector"}),timeout=120) as r,path.open("wb") as f:
        if urlsplit(r.url).netloc!=urlsplit(url).netloc: raise ValueError("Unexpected redirect")
        try:total=int(r.headers.get("Content-Length",0))
        except (TypeError,ValueError):total=0
        if not 0<total<=2*1024**3:total=0
        while b:=r.read(1024*1024):
            size+=len(b)
            if size>2*1024**3: raise ValueError("ImageBuilder archive too large")
            h.update(b);f.write(b)
            now=time.monotonic()
            if now-last>=2:
                print(f"RUSTWRT_METRIC:fetch:{size}:{total if total>=size else 0}:{min(2147483648,int(size/max(.001,now-started)))}",flush=True)
                last=now
    if size:print(f"RUSTWRT_METRIC:fetch:{size}:{size}:{min(2147483648,int(size/max(.001,time.monotonic()-started)))}",flush=True)
    if h.hexdigest()!=expected: raise ValueError("ImageBuilder SHA-256 mismatch")
    print("RUSTWRT_PHASE:verified",flush=True)
def validate_webserver_manifest(mode,text):
    # Both APK --manifest and OPKG list-installed expose package name first.
    names=set(re.findall(r"(?m)^([A-Za-z0-9][A-Za-z0-9_.+-]*)\s+(?:-\s+)?[0-9][^\r\n]*$",text))
    if mode=="nginx":
        required={"luci-nginx","nginx-ssl","nginx-mod-luci"}
        forbidden={"lighttpd","luci-app-uhttpd"}|{p for p in names if p.startswith("uhttpd")}
    elif mode=="lighttpd":
        required={"lighttpd","lighttpd-mod-cgi","lighttpd-mod-access","luci-base","luci-mod-admin-full","cgi-io"}
        forbidden={"nginx","nginx-ssl","nginx-mod-luci","lighttpd-mod-proxy","luci","luci-light","luci-ssl","luci-ssl-openssl","luci-nginx","luci-ssl-nginx","luci-app-uhttpd"}|{p for p in names if p.startswith("uhttpd")}
    else:return
    missing=required-names;conflict=forbidden&names
    if missing or conflict:raise ValueError("Resolved web server mismatch: missing "+", ".join(sorted(missing))+"; conflicting "+", ".join(sorted(conflict)))

def run_image(folder,profile,packages,output,overlay=None,rootfs_size=None):
    command=["make","image","PROFILE="+profile,"PACKAGES="+packages,"BIN_DIR="+str(output)]
    if overlay is not None:command.append("FILES="+str(overlay))
    if rootfs_size is not None:command.append("ROOTFS_PARTSIZE="+str(rootfs_size))
    for attempt in range(2):
        try:
            print("RUSTWRT_EVENT:image_start",flush=True)
            subprocess.run(command,cwd=folder,check=True,timeout=1400)
            print("RUSTWRT_EVENT:image_done",flush=True)
            return
        except subprocess.CalledProcessError:
            if attempt: raise
            print("RUSTWRT_EVENT:retry",flush=True)
            print("ImageBuilder failed; retrying once with the same verified archive and package cache",flush=True)
            if output.exists(): shutil.rmtree(output)
            time.sleep(3)
def manifest_with_progress(folder,command):
    # In known ImageBuilder Makefiles these two commands discard stdout during manifest.
    # Route that output to stderr while retaining the exact stdout manifest contract.
    makefile=folder/"Makefile"
    original=makefile.read_bytes()
    patched=original
    for target in (b"package_reload",b"package_install"):
        old=b"\t$(MAKE) "+target+b" >/dev/null"
        new=b"\t$(MAKE) "+target+b" >&2"
        if patched.count(old)==1:patched=patched.replace(old,new,1)
    if patched!=original:makefile.write_bytes(patched)
    try:
        return subprocess.run(command,cwd=folder,stdout=subprocess.PIPE,text=True,timeout=1200)
    finally:
        if patched!=original:makefile.write_bytes(original)

def main():
    p=argparse.ArgumentParser();p.add_argument("--output",type=Path,required=True);p.add_argument("--dry-run",action="store_true");a=p.parse_args()
    source,version,target,profile,packages=[os.environ.get(k,"") for k in ("FW_SOURCE","FW_VERSION","FW_TARGET","FW_PROFILE","FW_PACKAGES")]
    raw_settings=os.environ.get("FW_SETTINGS")
    if raw_settings is None and os.environ.get("GITHUB_EVENT_PATH"):
        raw_settings=json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text(encoding="utf8")).get("inputs",{}).get("settings","")
    settings=validate_build_credentials(validate_settings(raw_settings or ""))
    # Workflow commands are consumed by GitHub Actions but would print credentials
    # verbatim in local builds or external build-system logs.
    if os.environ.get("GITHUB_ACTIONS")=="true":
        for key in ("rootPasswordHash","wifiPsk","wifiPsk2g","wifiPsk5g","wanUsername","wanPassword","wifiPassphrase","cloudflaredToken","wwanPsk","hotspotKeys","extraWanCredentials"):
            if settings.get(key):print("::add-mask::"+settings[key].replace("%","%25"),flush=True)
        for key in json.loads(settings.get("hotspotKeys","{}")).values():print("::add-mask::"+key,flush=True)
        for pair in json.loads(settings.get("extraWanCredentials","{}")).values():
            for value in pair.values():print("::add-mask::"+value,flush=True)
    thirdparty=os.environ.get("FW_THIRDPARTY","")
    if thirdparty not in ("","1") or (source=="kwrt" and thirdparty):raise ValueError("Invalid third-party feed selection")
    base,packages=validate(source,version,target,profile,packages)
    phase("source")
    metadata=json.loads(get(base+"profiles.json"))
    if metadata.get("target")!=target or metadata.get("version_number")!=(version+"-SNAPSHOT" if source=="kwrt" else version) or profile not in metadata["profiles"]: raise ValueError("Unknown upstream profile")
    profile_images=metadata["profiles"][profile].get("images",[])
    image_types=validate_image_types(os.environ.get("FW_IMAGE_TYPES",""),source,target,version,profile,images=profile_images)
    if image_types and not uses_ext4(image_types):
        settings.pop("rootfsAutoExpand",None);settings.pop("rootfsExpandSize",None)
    validate_kernel_pin(settings,metadata)
    packages=with_pkgmgr_defaults(packages,source,version,target,metadata["arch_packages"])
    defaults=metadata.get("default_packages",[])+metadata["profiles"][profile].get("device_packages",[])
    phase("validation")
    validate_target_settings(settings,source,target)
    resolved=validate_selection(profile_policy_defaults(defaults,source,version,target),packages)
    validate_pkgmgr_selection(resolved,source,version,target,metadata["arch_packages"])
    validate_feature_packages(settings,resolved)
    phase("source")
    name,digest=builder(get(base+"sha256sums"))
    print("Validated:",source,version,target,profile,name,digest,flush=True)
    if a.dry_run:return
    if os.name!="posix":raise RuntimeError("Linux required")
    a.output=a.output.resolve()
    if a.output.exists() and any(a.output.iterdir()):raise ValueError("Output directory must be empty")
    a.output.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rustwrt-image-") as temp:
        work=Path(temp);archive=work/name;download(base+name,archive,digest)
        unpack=work/"unpacked";unpack.mkdir()
        print("RUSTWRT_EVENT:extract",flush=True)
        subprocess.run(["tar","-xf",str(archive),"-C",str(unpack),"--no-same-owner"],check=True)
        print("RUSTWRT_EVENT:extracted",flush=True)
        folders=[f for f in unpack.iterdir() if f.is_dir() and (f/"Makefile").is_file()]
        if len(folders)!=1:raise ValueError("Unexpected ImageBuilder layout")
        ext4_enabled=not image_types and enable_kwrt_ext4(folders[0],source,target,settings)
        staged=work/"output"
        overlay=work/"files"
        phase("feed")
        feed=configure(folders[0],overlay,source,version,metadata["arch_packages"]) or {}
        if thirdparty=="1":feed["thirdparty"]=configure(folders[0],overlay,source,version,metadata["arch_packages"],"thirdparty")
        print("RUSTWRT_EVENT:feeds_ready",flush=True)
        phase("configuration")
        branding=overlay_branding(overlay,source,version,target,profile,settings.get("brandName","RustWRT"))
        overlay_customization(overlay,settings)
        phase("packages")
        print("Checking complete package resolution with ImageBuilder manifest",flush=True)
        command=["make","manifest","PROFILE="+profile,"PACKAGES="+packages]
        for package in sorted(set(resolved)):
            if PKG.fullmatch(package) and not package.startswith("-"):
                print("RUSTWRT_LOG_PACKAGE:"+package,flush=True)
        manifest=manifest_with_progress(folders[0],command)
        print(manifest.stdout,flush=True);manifest.check_returncode()
        validate_webserver_manifest(settings.get("webserver"),manifest.stdout)
        # Only names in the resolved manifest and validated selection can appear in public install events.
        manifest_versions=dict(re.findall(r"(?m)^([A-Za-z0-9][A-Za-z0-9_.+-]{0,95})[ \t]+(?:-[ \t]+)?([0-9][A-Za-z0-9_.+~:=-]{0,95})[ \t]*$",manifest.stdout))
        if manifest_versions:print(f"RUSTWRT_METRIC:resolved:{len(manifest_versions)}:0:0",flush=True)
        known=set(resolved)|set(manifest_versions)
        for package in sorted(known):
            if PKG.fullmatch(package) and not package.startswith("-"):
                print("RUSTWRT_LOG_PACKAGE:"+package,flush=True)
        for package,version in sorted(manifest_versions.items()):
            print("RUSTWRT_RESOLVED:"+package+" "+version,flush=True)
        print("RUSTWRT_EVENT:manifest_done",flush=True)
        phase("image")
        if settings.get("rootfsSize"):print(f"RUSTWRT_METRIC:rootfs:{int(settings['rootfsSize'])}:0:0",flush=True)
        if image_types and all(t.startswith("file-") for t in image_types):
            run_image(folders[0],profile,packages,staged,overlay,settings.get("rootfsSize"))
            if not staged.is_dir():raise ValueError("No ImageBuilder output directory")
            retain_profile_files(staged,image_types,profile_images)
        elif image_types and set(image_types).issubset({"factory","sysupgrade"}):
            run_image(folders[0],profile,packages,staged,overlay,settings.get("rootfsSize"))
            if not staged.is_dir():raise ValueError("No ImageBuilder output directory")
            retain_profile_images(staged,image_types,profile_images)
        elif image_types:
            staged.mkdir()
            groups=build_groups(native_types(image_types))
            for index,group in enumerate(groups):
                print(f"RUSTWRT_METRIC:group:{index+1}:{len(groups)}:0",flush=True)
                set_config(folders[0],group,source,target)
                group_out=work/("selected-"+str(index))
                run_image(folders[0],profile,packages,group_out,overlay,settings.get("rootfsSize"))
                validate_generated(group_out,group)
                for path in group_out.rglob("*"):
                    if not path.is_file() or path.is_symlink():continue
                    if image_kind(path.name) in group:
                        shutil.copy2(path,staged/path.name)
                    elif path.name.endswith((".manifest",".buildinfo")) and index==0:
                        shutil.copy2(path,staged/path.name)
            convert_virtual_disks(staged,image_types)
            validate_generated(staged,image_types)
        else:
            run_image(folders[0],profile,packages,staged,overlay,settings.get("rootfsSize"))
            if not staged.is_dir():raise ValueError("No ImageBuilder output directory")
            if ext4_enabled:require_ext4_images(staged)
        phase("export")
        images=export_images(staged,a.output)
        print("RUSTWRT_EVENT:export_done",flush=True)
        outputs=[p for p in a.output.rglob("*") if p.is_file() and not p.is_symlink()]
        if outputs:print(f"RUSTWRT_METRIC:images:{len(outputs)}:{sum(p.stat().st_size for p in outputs)}:0",flush=True)
    result={"brand":branding["brand"],"branding":branding,"source":source,"version":version,"target":target,"profile":profile,"packageChanges":packages,"imagebuilder":{"name":name,"sha256":digest},"images":images}
    if image_types:result["imageTypes"]=list(image_types)
    result["rustwrtFeed"]=feed
    result["customization"]={k:v for k,v in settings.items() if k not in ("rootPasswordHash","wifiPsk","wifiPsk2g","wifiPsk5g","wanUsername","wanPassword","wifiPassphrase","cloudflaredToken","wwanPsk","hotspotKeys","extraWanCredentials")}
    (a.output/"build-manifest.json").write_text(json.dumps(result,indent=2),encoding="utf-8")
if __name__=="__main__":
    try:main()
    except subprocess.TimeoutExpired:
        print("RUSTWRT_FAILURE:timeout",flush=True);raise
    except Exception:
        print("RUSTWRT_FAILURE:"+PHASE,flush=True);raise
