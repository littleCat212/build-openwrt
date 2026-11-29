"""Generate a static, upstream-backed firmware catalog (no firmware downloads)."""
import argparse, concurrent.futures, datetime, hashlib, json, re, sys, time
from pathlib import Path
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from urllib.parse import urlsplit

ROOT=Path(__file__).resolve().parents[1]
TOKEN=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+,-]{0,199}\Z")
VERSION=re.compile(r"\d+\.\d+\.\d+\Z")
MIN_FIRMWARE_MAJOR=24
def supported_version(v):
    return isinstance(v,str) and bool(VERSION.fullmatch(v)) and int(v.split(".")[0])>=MIN_FIRMWARE_MAJOR
SHA=re.compile(r"[a-fA-F0-9]{64}\Z")
def safe(v): return isinstance(v,str) and bool(TOKEN.fullmatch(v)) and v not in (".","..")
def load_config():
    c=json.loads((ROOT/"config/sources.json").read_text(encoding="utf-8"))
    for s in c["sources"]:
        u=urlsplit(s["base"])
        if not safe(s["id"]) or u.scheme!="https" or not u.hostname or u.username or u.password or u.query or u.fragment or u.path not in ("","/"): raise ValueError("Invalid source")
    return c
def get(url):
    for attempt in range(3):
        try:
            with urlopen(Request(url,headers={"User-Agent":"RustWRT-firmware-selector/0.1"}),timeout=20) as r:
                if urlsplit(r.url).netloc!=urlsplit(url).netloc: raise ValueError("Unexpected redirect")
                b=r.read(20*1024*1024+1)
                if len(b)>20*1024*1024: raise ValueError("Metadata too large")
                return b.decode("utf-8")
        except HTTPError as e:
            if e.code in (404,403): raise
            if attempt==2: raise
        except (OSError,TimeoutError):
            if attempt==2: raise
        time.sleep(attempt+1)
def dirs(html):
    return sorted(set(x for x in re.findall(r'href=["\']([^"\']+)/["\']',html) if safe(x)))
def releases(html,n):
    versions=sorted((v for v in dirs(html) if supported_version(v)),key=lambda x:tuple(map(int,x.split("."))),reverse=True)
    selected={}
    for v in versions: selected.setdefault(v.rsplit(".",1)[0],v)
    return list(selected.values())[:n]
def normalize(meta,source,version,target):
    if meta.get("target")!=target or meta.get("version_number")!=(version+"-SNAPSHOT" if source["id"]=="kwrt" else version): raise ValueError("Profile metadata target/version mismatch")
    rows=[]
    for pid,p in meta["profiles"].items():
        if not safe(pid): continue
        images=[]
        for i in p.get("images",[]):
            if not safe(i.get("name")) or not SHA.fullmatch(str(i.get("sha256",""))): continue
            images.append({"name":i["name"],"sha256":i["sha256"].lower(),"type":str(i.get("type","other")),"filesystem":str(i.get("filesystem","")),"size":i.get("size") if isinstance(i.get("size"),int) else None})
        if not images: continue
        titles=[" ".join(str(t.get(k,"")) for k in ("vendor","model","variant")).strip() for t in p.get("titles",[]) if isinstance(t,dict)]
        rows.append({"id":pid,"target":target,"arch":meta.get("arch_packages",""),"title":" / ".join(t for t in titles if t) or pid,"aliases":p.get("supported_devices",[]),"images":images,"packages":sorted(set(x for x in meta.get("default_packages",[])+p.get("device_packages",[]) if safe(x)))})
    return rows
def parallel(fn,items):
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex: return list(ex.map(fn,items))
def build(source,version,limit=0):
    base=source["base"]+"/releases/"+version+"/targets/"
    families=dirs(get(base))
    kwrt=source["id"]=="kwrt"
    def sub(f):
        try:return [f+"/"+s for s in dirs(get(base+f+"/"))]
        except HTTPError as e:
            if kwrt and e.code==404:return []
            raise
    targets=[t for sublist in parallel(sub,families) for t in sublist]
    if limit: targets=targets[:limit]
    def profile(t):
        try:
            rows=normalize(json.loads(get(base+t+"/profiles.json")),source,version,t)
            if kwrt:
                try:
                    sums=get(base+t+"/sha256sums")
                    matches=re.findall(r"(?m)^([a-fA-F0-9]{64})\s+\*?(kwrt-imagebuilder-[A-Za-z0-9_.+-]+\.Linux-x86_64\.tar\.(?:zst|xz))\s*$",sums)
                except HTTPError as e:
                    if e.code!=404:raise
                    matches=[]
                for row in rows:row["buildable"]=len(matches)==1
            return t,rows
        except HTTPError as e:
            if e.code==404: return t,None
            raise
    profiles=parallel(profile,targets)
    rows=sorted([r for _,rr in profiles if rr is not None for r in rr],key=lambda r:(r["title"].casefold(),r["target"],r["id"]))
    if not rows: raise ValueError("No valid profiles for "+source["id"]+" "+version)
    return {"source":source["id"],"version":version,"devices":rows,"missingProfiles":[t for t,rr in profiles if rr is None],"targetCount":len(targets),"sample":bool(limit)}
def main():
    p=argparse.ArgumentParser();p.add_argument("--output",type=Path,default=ROOT/"public/data");p.add_argument("--branches",type=int);p.add_argument("--limit-targets",type=int,default=0);a=p.parse_args()
    c=load_config(); a.output.mkdir(parents=True,exist_ok=True)
    manifest={"generatedAt":datetime.datetime.now(datetime.timezone.utc).isoformat(),"sources":[],"sample":bool(a.limit_targets)}
    for s in c["sources"]:
        vs=[s["release"]] if s["id"]=="kwrt" else releases(get(s["base"]+"/releases/"),a.branches or c["stableBranches"])
        if not vs: raise ValueError("No stable releases")
        entry={**s,"versions":[]}
        for v in vs:
            data=build(s,v,a.limit_targets)
            raw=json.dumps(data,ensure_ascii=False,separators=(",",":")).encode("utf-8")
            digest=hashlib.sha256(raw).hexdigest()
            name=f'{s["id"]}-{v}-{digest[:12]}.json'
            (a.output/name).write_bytes(raw)
            entry["versions"].append({"version":v,"file":name,"devices":len(data["devices"]),"targets":data["targetCount"],"missingProfiles":len(data["missingProfiles"]),"sha256":digest})
            print(s["id"],v,len(data["devices"]),"devices",data["targetCount"],"targets",len(data["missingProfiles"]),"without profiles",flush=True)
        manifest["sources"].append(entry)
    tmp=a.output/"manifest.tmp";tmp.write_text(json.dumps(manifest,ensure_ascii=False,indent=2),encoding="utf-8");tmp.replace(a.output/"manifest.json")
    # Remove old generated data only after the manifest has been published.
    keep={v["file"] for s in manifest["sources"] for v in s["versions"]}
    for f in a.output.glob("*.json"):
        if f.name!="manifest.json" and f.name not in keep: f.unlink()
if __name__=="__main__":main()
