"""RustWRT presentation branding without changing upstream ABI or upgrade identity."""
import hashlib,json,re,shutil,shlex
from pathlib import Path

IMAGE=re.compile(r"\.(?:bin|img|img\.gz|itb|iso|tar(?:\.gz|\.bz2)?|vmdk|vdi|qcow2|vhdx|trx|ubi|ubifs|fip|chk|fit|lxl|gz|dtb|scr)$")
def sha(path):
    with path.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()

def overlay_branding(overlay,source,version,target,profile,brand="RustWRT"):
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9 ._-]{0,30}[A-Za-z0-9])?",brand):raise ValueError("Invalid firmware brand name")
    etc=overlay/"etc";etc.mkdir(parents=True,exist_ok=True)
    (etc/"banner").write_text(
        "\n  "+("R U S T W R T" if brand=="RustWRT" else brand)+"\n  Custom router firmware | "+version+
        "\n  https://rustwrt.pages.dev/\n\n",encoding="utf-8")
    release={"brand":brand,"edition":"custom-image","upstream":source,"upstreamVersion":version,"target":target,"profile":profile}
    (etc/"rustwrt-release").write_text(json.dumps(release,indent=2)+"\n",encoding="utf-8")
    # Add independent presentation assets. Modify only recognized LuCI template
    # expressions, never distro identity, upgrade metadata or copyright notices.
    assets=overlay/"www/luci-static/rustwrt-brand";assets.mkdir(parents=True,exist_ok=True)
    width=max(100,len(brand)*15+28)
    (assets/"logo.svg").write_text(f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="40" viewBox="0 0 {width} 40"><rect width="100%" height="40" rx="6" fill="#006f65"/><text x="14" y="27" font-family="sans-serif" font-size="22" font-weight="bold" fill="white">{brand}</text></svg>\n',encoding="utf-8")
    (assets/"icon.svg").write_text(f'<svg xmlns="http://www.w3.org/2000/svg" width="48" height="48" viewBox="0 0 48 48"><rect width="48" height="48" rx="9" fill="#006f65"/><text x="24" y="34" text-anchor="middle" font-family="sans-serif" font-size="30" font-weight="bold" fill="white">{brand[0].upper()}</text></svg>\n',encoding="utf-8")
    # The package supplies the templates; patch after package installation. Handle
    # both 24.10 and 25.12 hostname expressions and the Argon login template.
    expr="'"+brand+"'"
    sed=[r'/<title>\|class="brand"\|const hostname = striptags/s/boardinfo[.]hostname/'+expr+'/g',r'/<title>\|class="brand"\|const hostname = striptags/s/boardinfo?[.]hostname/'+expr+'/g',r's|src="{{ media }}/brand[.]png" alt="OpenWrt"|src="/luci-static/rustwrt-brand/logo.svg" alt="'+brand+'"|g',r's|src="{{ media }}/img/argon[.]svg"|src="/luci-static/rustwrt-brand/icon.svg"|g',r'/<link[^>]*rel="icon"/s|href="{{ media }}/logo_48[.]png"|href="/luci-static/rustwrt-brand/icon.svg"|g',r'/<link[^>]*rel="icon"/s|href="{{ media }}/logo[.]svg"|href="/luci-static/rustwrt-brand/icon.svg"|g']
    script=etc/"uci-defaults/99-y-rustwrt-branding";script.parent.mkdir(parents=True,exist_ok=True)
    script.write_text('#!/bin/sh\n# Presentation only. Preserve upstream identity.\nfor f in /usr/share/ucode/luci/template/themes/*/header.ut /usr/share/ucode/luci/template/themes/*/header_login.ut /usr/share/ucode/luci/template/themes/*/sysauth.ut; do\n  [ -f "$f" ] && [ ! -L "$f" ] || continue\n  sed -i '+" ".join("-e "+shlex.quote(e) for e in sed)+' "$f" || exit 1\ndone\nrm -f /tmp/luci-indexcache /tmp/luci-indexcache.*\nexit 0\n',encoding="utf-8")
    script.chmod(0o755)
    # Do not replace os-release, openwrt_release, board.json, signing keys or license files.
    return release

def branded_name(name):
    # Keep the version, target, layout and suffix exactly as generated.
    for prefix in ("openwrt-","immortalwrt-","kwrt-"):
        if name.startswith(prefix):return "rustwrt-"+name[len(prefix):]
    return name if name.startswith("rustwrt-") else "rustwrt-"+name

def export_images(staged,output):
    images=[];seen=set()
    for f in sorted(staged.rglob("*")):
        if not f.is_file() or f.is_symlink():continue
        rel=f.relative_to(staged)
        if IMAGE.search(f.name):
            dest=output/branded_name(f.name)
            if dest.name in seen:raise ValueError("Duplicate branded firmware filename")
            seen.add(dest.name);shutil.copy2(f,dest)
            images.append({"path":dest.name,"upstreamGeneratedPath":rel.as_posix(),"sha256":sha(dest),"size":dest.stat().st_size})
        elif f.name in ("profiles.json","sha256sums") or f.name.endswith((".manifest",".buildinfo")):
            dest=output/"upstream-metadata"/rel;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(f,dest)
    if not images:raise ValueError("No firmware images produced")
    (output/"SHA256SUMS").write_text("".join(x["sha256"]+"  "+x["path"]+"\n" for x in images),encoding="utf-8")
    return images
