"""Public GitHub runner: fetch private job, build without credentials in logs, upload private files."""
import hashlib,json,os,re,subprocess,sys,tempfile
from pathlib import Path
from urllib.request import Request,urlopen
from urllib.error import HTTPError
BASE="https://rustwrt-firmware-selector.pages.dev/api/build-runner"
ROOT=Path(__file__).resolve().parents[1]
STATE=Path(os.environ["RUNNER_TEMP"])/"rustwrt-public-job"
CHUNK=16*1024*1024

def api(action,id="",data=b"",index=None,file=None):
    url=BASE+"?action="+action+("&id="+id if id else "")+("&index="+str(index) if index is not None else "")+("&file="+str(file) if file is not None else "")
    req=Request(url,data=data,headers={"Authorization":"Bearer "+os.environ["BUILD_RUNNER_SECRET"].strip(),"Content-Type":"application/octet-stream","User-Agent":"RustWRT-Public-Builder/1.0"},method="POST")
    with urlopen(req,timeout=120) as r:return json.load(r)

def claim():
    job=api("claim")
    if not job.get("id"):return False
    STATE.mkdir(mode=0o700,exist_ok=False)
    f=STATE/"job.json";f.write_text(json.dumps(job),encoding="utf8");f.chmod(0o600)
    return True

def container_build():
    p=json.loads(Path("/request/job.json").read_text())["payload"]
    env={"PATH":os.environ["PATH"],"HOME":"/tmp","LANG":"C.UTF-8"}
    for k in ("source","version","target","profile","packages","settings","thirdparty"):env["FW_"+k.upper()]=p.get(k,"")
    env["FW_IMAGE_TYPES"]=p.get("imageTypes","")
    subprocess.run([sys.executable,str(ROOT/"tools/custom_image.py"),"--output","/output"],env=env,check=True,timeout=3100)

def build():
    output=STATE/"firmware";output.mkdir(mode=0o700)
    # Isolate package execution from the GitHub runner and its secrets. The container
    # receives only the current request and an empty output directory, not runner state.
    command=["docker","run","--rm","--init","--user",f"{os.getuid()}:{os.getgid()}","--security-opt","no-new-privileges", "--mount",f"type=bind,src={ROOT},dst=/src,readonly", "--mount",f"type=bind,src={STATE/'job.json'},dst=/request/job.json,readonly", "--mount",f"type=bind,src={output},dst=/output", "--env","RUNNER_TEMP=/tmp", "rustwrt-builder:local","python3","/src/tools/public_runner.py","container-build"]
    with (STATE/"build.log").open("wb") as log:
        subprocess.run(command,stdout=log,stderr=subprocess.STDOUT,check=True,timeout=3200)
    files=output_files()
    if not files or len(files)>128 or sum(f.stat().st_size for f in files)>32*CHUNK:raise ValueError("Output limit")

def output_files():
    return [f for f in sorted((STATE/"firmware").rglob("*")) if f.is_file() and not f.is_symlink() and f.stat().st_size>0]


FAILURES={"validation","source","feed","configuration","packages","image","export","timeout","storage","setup","upload","unknown"}
def failure_code(path):
    # Never transmit or print the raw private build log. Only a fixed code is returned.
    if not path.is_file():return "setup"
    with path.open("rb") as f:
        f.seek(max(0,path.stat().st_size-262144));tail=f.read().decode("utf8",errors="replace")
    matches=re.findall(r"(?m)^RUSTWRT_FAILURE:([a-z]+)\s*$",tail)
    code=matches[-1] if matches and matches[-1] in FAILURES else "unknown"
    if code in ("image","packages") and re.search(r"(?i)(image (?:is )?too (?:big|large)|image size exceeds|no space left on device|not enough space|filesystem too large)",tail):return "storage"
    return code

def report_failure(id,code):
    if code not in FAILURES:code="unknown"
    api("fail",id,json.dumps({"code":code}).encode());print("Build failure category:",code,flush=True)

def finish(success):
    job=json.loads((STATE/"job.json").read_text());id=job["id"]
    if not success:report_failure(id,failure_code(STATE/"build.log"));return
    try:
        files=[]
        for index,path in enumerate(output_files()):
            h=hashlib.sha256();parts=0;size=0
            with path.open("rb") as f:
                while data:=f.read(CHUNK):
                    api("file-part",id,data,parts,index);parts+=1;size+=len(data);h.update(data)
            meta={"index":index,"name":path.name,"size":size,"sha256":h.hexdigest()}
            api("file-finish",id,json.dumps(dict(meta,parts=parts)).encode(),file=index)
            files.append(meta)
        api("files-finish",id,json.dumps(files).encode())
    except Exception:
        try:report_failure(id,"upload")
        except Exception:pass
        raise

if __name__=="__main__":
    try:
        command=sys.argv[1]
        if command=="claim":
            claimed=claim()
            with open(os.environ["GITHUB_OUTPUT"],"a") as f:f.write("claimed="+str(claimed).lower()+"\n")
            print("Build claimed" if claimed else "No queued job")
        elif command=="build":build();print("Firmware image generated")
        elif command=="container-build":container_build()
        elif command=="finish":finish(sys.argv[2]=="success");print("Build result recorded")
        else:raise ValueError()
    except HTTPError as e:
        print("Runner API HTTP status:",e.code,file=sys.stderr);sys.exit(1)
    except Exception as e:
        print("Runner operation error category:",type(e).__name__,file=sys.stderr)
        # Do not print exceptions, subprocess commands, payloads or remote responses.
        print("RustWRT runner operation failed",file=sys.stderr);sys.exit(1)
