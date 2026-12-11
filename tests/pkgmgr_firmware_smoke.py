"""Boot the real x86 image built with an empty caller package list; no transactions."""
import gzip,json,re,select,shutil,subprocess,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from image_selection import write_raw_disk

def wait_for(proc,pattern,log,timeout,repeat=None):
    data=b"";deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        if not select.select([proc.stdout],[],[],1)[0]:
            if repeat:repeat()
            continue
        chunk=proc.stdout.read1(65536)
        if not chunk:break
        log.write(chunk);log.flush();data+=chunk
        match=re.search(pattern,data)
        if match:return match
    raise RuntimeError("Console timeout: "+repr(pattern))

def main():
    images,version,output=Path(sys.argv[1]),sys.argv[2],Path(sys.argv[3])
    output.mkdir()
    expected=["rustwrt-pkgmgr","rustwrt-pkgmgr-apk" if version=="24.10.8" else "rustwrt-pkgmgr-opkg"]
    manifests=list(images.rglob("*.manifest"))
    assert manifests,"Missing installed package manifest"
    packages={line.split()[0] for manifest in manifests for line in manifest.read_text().splitlines() if line.strip()}
    assert set(expected)<=packages,(expected,sorted(packages))
    candidates=[p for p in images.rglob("*.img.gz") if "efi" not in p.name]
    assert len(candidates)==1,candidates
    disk=output/"disk.raw"
    write_raw_disk(candidates[0],disk)
    checks={
        "entrypoint":"test -x /usr/sbin/rustwrt-pkgmgr",
        "version":"rustwrt-pkgmgr version",
        "capabilities":"rustwrt-pkgmgr capabilities",
        "primary":"opkg --version" if version=="24.10.8" else "apk --version",
        "installed":"opkg list-installed | grep -q '^rustwrt-pkgmgr '" if version=="24.10.8" else "apk info -e rustwrt-pkgmgr rustwrt-pkgmgr-opkg",
        "engine":"opkg list-installed | grep -q '^rustwrt-pkgmgr-apk '" if version=="24.10.8" else "test -r /lib/apk/db/installed",
    }
    args=["qemu-system-x86_64","-accel","tcg","-m","256","-display","none","-monitor","none","-serial","stdio","-drive",f"file={disk},format=raw,snapshot=on","-net","none"]
    results={}
    with (output/"console.log").open("wb") as log,subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT) as proc:
        def send(line):proc.stdin.write(line.encode()+b"\n");proc.stdin.flush()
        try:
            wait_for(proc,rb"Please press Enter to activate this console",log,230)
            wait_for(proc,rb"root@[^:\r\n]+:[^\r\n]*# ",log,60,lambda:send(""))
            wait_for(proc,rb"\r?\nPKGMGR_READY\r?\n",log,25,lambda:send("    printf '\\nPKGMGR_READY\\n'"))
            for name,command in checks.items():
                send(f"({command}); printf '\\nPKGMGR_{name}=%s\\n' \"$?\"")
                match=wait_for(proc,rb"\r?\nPKGMGR_"+name.encode()+rb"=(\d+)\r?\n",log,45)
                results[name]=int(match[1])
                print(name,results[name],flush=True)
        finally:
            proc.terminate()
            try:proc.wait(timeout=8)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()
    disk.unlink()
    (output/"result.json").write_text(json.dumps({"version":version,"packages":expected,"checks":results},indent=2)+"\n")
    assert results and all(code==0 for code in results.values()),results
if __name__=="__main__":main()
