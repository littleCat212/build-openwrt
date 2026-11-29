"""Translate private builder output into bounded, fixed event codes only."""
import re
MAX_EVENTS=256
PHASES={b"validation",b"source",b"feed",b"configuration",b"packages",b"image",b"export",b"verified"}
class SafeBuildLog:
    def __init__(self):
        self.events=["prepare"]
        self.pending=b""
        self.skip=False
        self.packages=0
        self.batches=0
    def add(self,code):
        if len(self.events)<MAX_EVENTS-1 and self.events[-1]!=code:
            self.events.append(code)
    def line(self,line):
        m=re.fullmatch(rb"RUSTWRT_PHASE:([a-z]+)",line.rstrip(b"\r"))
        if m and m[1] in PHASES:
            self.add(m[1].decode("ascii"))
        elif re.match(rb"^(?:Installing [A-Za-z0-9_.+-]+ |\([0-9]+/[0-9]+\) Installing )",line):
            self.packages+=1
            if self.packages%25==0 and self.batches<80 and len(self.events)<MAX_EVENTS-16:
                self.events.append("package_batch")
                self.batches+=1
        elif line.startswith((b"Creating filesystem",b"Creating ext4 filesystem",b"Creating squashfs")):
            self.add("filesystem")
        elif line.startswith((b"gzip ",b"Compressing firmware image")):
            self.add("compression")
    def feed(self,data):
        # Never buffer an unbounded line or parse its truncated suffix.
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
