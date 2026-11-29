"""Bounded typed progress snapshots. No raw builder output leaves the runner."""
import json,re,time
MAX_EVENTS=2048
PHASES={b"validation",b"source",b"feed",b"configuration",b"packages",b"image",b"export",b"verified"}
FIXED={b"download",b"extract",b"extracted",b"feeds_ready",b"retry",b"partition",b"filesystem_ext4",b"filesystem_squashfs",b"manifest_done",b"image_done",b"image_start",b"export_done",b"build_start",b"rootfs_finalize",b"package_install",b"package_reload",b"image_assemble"}
NAME=rb"[A-Za-z0-9][A-Za-z0-9_.+-]{0,95}"
VERSION=rb"[A-Za-z0-9][A-Za-z0-9_.+~:=-]{0,95}"
INSTALL=re.compile(rb"^\s*(?:\(([0-9]{1,6})/([0-9]{1,6})\) )?Installing ("+NAME+rb") \(("+VERSION+rb")\)(?: to [A-Za-z0-9_-]{1,32}\.\.\.)?\s*$")
CONFIGURE=re.compile(rb"^\s*Configuring ("+NAME+rb")\.\s*$")
DOWNLOAD=re.compile(rb"^\s*Downloading (?:https?://|file://)[^\s]+/([A-Za-z0-9_.+~%:=-]+)\.ipk\.?\s*$")
MISSING=re.compile(rb"^\s*(?:Unknown package ['\x22]("+NAME+rb")['\x22]\.\s*|\*?\s*opkg_install_cmd: Cannot install package ("+NAME+rb")\.\s*)$")
MANIFEST=re.compile(rb"^RUSTWRT_RESOLVED:("+NAME+rb") ("+VERSION+rb")$")
ALLOW=re.compile(rb"^RUSTWRT_LOG_PACKAGE:("+NAME+rb")$")
METRIC=re.compile(rb"^RUSTWRT_METRIC:(fetch|resolved|rootfs|group|images):([0-9]{1,10}):([0-9]{1,10}):([0-9]{1,10})$")
def append_event(snapshot,elapsed,*event):
    snapshot["seq"]+=1
    snapshot["events"].append([min(86400,max(0,int(elapsed))),*event])
    while len(snapshot["events"])>MAX_EVENTS or len(json.dumps(snapshot,separators=(",",":")).encode("ascii"))>245760:
        del snapshot["events"][0]
class SafeBuildLog:
    def __init__(self,private_values=()):
        self.started=time.monotonic()
        self.data={"v":3,"seq":0,"events":[]}
        self.pending=b""
        self.skip=False
        self.packages=0
        self.allowed=set()
        self.phase=""
        self.private=[v.encode("utf8").lower() for v in private_values if isinstance(v,str) and v]
    @property
    def seq(self):return self.data["seq"]
    @property
    def events(self):return self.data["events"]
    def snapshot(self):return self.data
    def add(self,*event,repeat=False):
        if not repeat and self.events and self.events[-1][1:]==list(event):return
        append_event(self.data,time.monotonic()-self.started,*event)
    def secret(self,value):return any(v in value.lower() for v in self.private)
    def line(self,line):
        line=line.rstrip(b"\r")
        m=re.fullmatch(rb"RUSTWRT_PHASE:([a-z]+)",line)
        if m and m[1] in PHASES:
            self.phase=m[1].decode("ascii");self.add(self.phase);return
        m=MANIFEST.fullmatch(line)
        if m and self.phase=="packages" and m[1] in self.allowed and not self.secret(m[2]):
            self.add("resolved_pkg",m[1].decode("ascii"),m[2].decode("ascii"),repeat=True);return
        m=ALLOW.fullmatch(line)
        if m and self.phase=="packages":
            if len(self.allowed)<8192 and not self.secret(m[1]):self.allowed.add(m[1])
            return
        m=re.fullmatch(rb"RUSTWRT_EVENT:([a-z_]+)",line)
        if m and m[1] in FIXED:self.add(m[1].decode("ascii"),repeat=True);return
        m=METRIC.fullmatch(line)
        if m:
            kind=m[1].decode("ascii");a,b,c=map(int,m.groups()[1:])
            if ((kind=="fetch" and 0<a<=2147483648 and (b==0 or a<=b<=2147483648) and c<=2147483648)
                or (kind=="resolved" and 0<a<=8192 and b==c==0)
                or (kind=="rootfs" and 0<a<=16777216 and b==c==0)
                or (kind=="group" and 0<a<=b<=32 and c==0)
                or (kind=="images" and 0<a<=128 and 0<b<=536870912 and c==0)):
                self.add(kind,a,b,c,repeat=True)
            return
        if self.phase in ("packages","image"):
            if line.strip()==b"Installing packages...":self.add("package_install");return
            if line.strip()==b"Finalizing root filesystem...":self.add("rootfs_finalize");return
            if line.strip()==b"Building images...":self.add("image_assemble");return
            if line.strip()==b"Building package index...":self.add("package_reload");return
            m=DOWNLOAD.fullmatch(line)
            if m:
                fields=m[1].split(b"_")
                # Architecture names such as x86_64 also contain underscores.
                for i in range(len(fields)-2,0,-1):
                    name=b"_".join(fields[:i])
                    if name in self.allowed:
                        self.add("pkg_fetch",name.decode("ascii"),repeat=True);break
                return
            m=MISSING.fullmatch(line)
            if m:
                name=m[1] or m[2]
                if name in self.allowed:self.add("pkg_missing",name.decode("ascii"),repeat=True)
                return
            m=INSTALL.fullmatch(line)
            if m:
                if m[3] in self.allowed:
                    i,n=int(m[1] or 0),int(m[2] or 0)
                    if not 0<i<=n<=100000:i=n=0
                    version="" if self.secret(m[4]) else m[4].decode("ascii")
                    self.add("install",m[3].decode("ascii"),version,i,n,repeat=True)
                else:
                    self.packages+=1
                    if self.packages%25==0:self.add("unlisted",25,repeat=True)
                return
            m=CONFIGURE.fullmatch(line)
            if m and m[1] in self.allowed:self.add("configure",m[1].decode("ascii"),repeat=True);return
        if line.startswith(b"Creating ext4 filesystem"):self.add("filesystem_ext4")
        elif line.startswith(b"Creating squashfs"):self.add("filesystem_squashfs")
        elif line.startswith((b"Creating partition table",b"Creating partitions")):self.add("partition")
        elif line.startswith(b"Creating filesystem"):self.add("filesystem")
        elif line.startswith((b"gzip ",b"Compressing firmware image")):self.add("compression")
        elif re.search(rb"(?i)no space left on device|image (?:is )?too (?:big|large)|filesystem too large",line):self.add("warn_storage")
        elif re.search(rb"(?i)unable to select packages|cannot satisfy (?:the following )?dependencies|unsatisfiable constraints",line):self.add("warn_dependencies")
        elif re.search(rb"(?i)signature verification failed|bad signature|signature check failed",line):self.add("warn_signature")
    def feed(self,data):
        for i,part in enumerate(data.split(b"\n")):
            if i:
                if not self.skip:self.line(self.pending)
                self.pending=b"";self.skip=False
            if not self.skip:
                if len(self.pending)+len(part)>8192:self.pending=b"";self.skip=True
                else:self.pending+=part
