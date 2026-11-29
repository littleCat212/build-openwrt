"""Bounded structured progress events; never forward raw builder lines."""
import re
MAX_EVENTS=512
PHASES={b"validation",b"source",b"feed",b"configuration",b"packages",b"image",b"export",b"verified"}
NAME=rb"[A-Za-z0-9][A-Za-z0-9_.+-]{0,95}"
INSTALL=re.compile(rb"^(?:\([0-9]{1,6}/[0-9]{1,6}\) )?Installing ("+NAME+rb") \([A-Za-z0-9][A-Za-z0-9_.+~:=-]{0,159}\)(?: to [A-Za-z0-9_-]{1,32}\.\.\.)?\s*$")
CONFIGURE=re.compile(rb"^Configuring ("+NAME+rb")\.\s*$")
ALLOW=re.compile(rb"^RUSTWRT_LOG_PACKAGE:("+NAME+rb")$")
class SafeBuildLog:
    def __init__(self,private_values=()):
        self.events=["prepare"]
        self.seq=1
        self.pending=b""
        self.skip=False
        self.packages=0
        self.allowed=set()
        self.phase=""
        self.private=[v.encode("utf8").lower() for v in private_values if isinstance(v,str) and len(v)>=4]
    def snapshot(self):
        return {"v":2,"seq":self.seq,"events":self.events[:]}
    def add(self,code,repeat=False):
        if not repeat and self.events[-1]==code:return
        self.events.append(code)
        self.seq+=1
        if len(self.events)>MAX_EVENTS:del self.events[0]
    def line(self,line):
        line=line.rstrip(b"\r")
        m=re.fullmatch(rb"RUSTWRT_PHASE:([a-z]+)",line)
        if m and m[1] in PHASES:
            self.phase=m[1].decode("ascii")
            self.add(self.phase)
            return
        m=ALLOW.fullmatch(line)
        if m and self.phase=="packages":
            if len(self.allowed)<8192 and not any(v in m[1].lower() for v in self.private):
                self.allowed.add(m[1])
            return
        if self.phase=="image":
            m=INSTALL.fullmatch(line)
            if m:
                if m[1] in self.allowed:self.add("install:"+m[1].decode("ascii"),True)
                else:
                    self.packages+=1
                    if self.packages%25==0:self.add("package_batch",True)
                return
            m=CONFIGURE.fullmatch(line)
            if m and m[1] in self.allowed:
                self.add("configure:"+m[1].decode("ascii"),True)
                return
        if line.startswith((b"Creating filesystem",b"Creating ext4 filesystem",b"Creating squashfs")):
            self.add("filesystem")
        elif line.startswith((b"gzip ",b"Compressing firmware image")):
            self.add("compression")
    def feed(self,data):
        for i,part in enumerate(data.split(b"\n")):
            if i:
                if not self.skip:self.line(self.pending)
                self.pending=b""
                self.skip=False
            if not self.skip:
                if len(self.pending)+len(part)>8192:
                    self.pending=b""
                    self.skip=True
                else:self.pending+=part
