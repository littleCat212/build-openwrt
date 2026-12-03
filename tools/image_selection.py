"""Constrain native ImageBuilder output to verified target-specific image types."""
import re
from pathlib import Path
import struct
import zlib
from kwrt_ext4 import enable_kwrt_ext4
from branding import IMAGE

TYPES=("ext4-efi","ext4-bios","squashfs-efi","squashfs-bios")
VM_TYPES=("vmdk","vhdx","qcow2")
OUTPUT_TYPES=TYPES+VM_TYPES+("rootfs-tar",)
PROFILE_TYPES=("factory","sysupgrade")
def simple_profile_choices(images):
    """Only expose standard single-file squashfs pairs, not board-specific flash layouts."""
    if not isinstance(images,list):return ()
    counts={kind:0 for kind in PROFILE_TYPES}
    for image in images:
        if not isinstance(image,dict) or image.get("type") not in (*PROFILE_TYPES,"kernel"):return ()
        kind=image["type"]
        if kind in counts:
            name=image.get("name")
            if not isinstance(name,str) or not name.endswith("-squashfs-"+kind+".bin"):return ()
            counts[kind]+=1
    return PROFILE_TYPES if all(counts[kind]==1 for kind in PROFILE_TYPES) else ()
BOARD_FILE_NAME=re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.+-]{0,219}$")
BOARD_FILE_SUFFIX=re.compile(r"\.(?:bin|img(?:\.gz)?|itb|iso|tar(?:\.gz|\.bz2)?|vmdk|vdi|qcow2|vhdx|trx|ubi|ubifs|fip|chk|fit|lxl|gz|dtb|scr)$")
BOARD_SHA=re.compile(r"^[a-fA-F0-9]{64}$")
def profile_file_choices(images):
    """Exact opaque checksum-derived IDs; metadata is obtained from upstream profiles.json."""
    if not isinstance(images,list):return ()
    selected=[]
    counts={}
    for image in images:
        if not isinstance(image,dict):continue
        name,digest=image.get("name"),image.get("sha256")
        if not isinstance(name,str) or not BOARD_FILE_NAME.fullmatch(name) or not BOARD_FILE_SUFFIX.search(name):continue
        if not isinstance(digest,str) or not BOARD_SHA.fullmatch(digest):continue
        key="file-"+digest[:20].lower()
        counts[key]=counts.get(key,0)+1
        selected.append((name,key))
    return tuple(id for _,id in sorted(selected) if counts[id]==1)[:32]
def native_types(types):
    requested=set(types)
    if requested.intersection(VM_TYPES):requested.add("ext4-efi")
    return tuple(t for t in TYPES if t in requested)+(("rootfs-tar",) if "rootfs-tar" in requested else ())
def uses_ext4(types):return any(t.startswith("ext4-") or t in VM_TYPES for t in types)
def validate_image_types(value,source,target,version="",profile="",images=None):
    if not value:
        return ()
    if source in ("openwrt","immortalwrt","kwrt") and target=="x86/64":
        available=OUTPUT_TYPES
    elif (source,target,profile)==("openwrt","armsr/armv8","generic") and version in ("24.10.8","25.12.6"):
        available=("ext4-efi","squashfs-efi")
    elif source in ("openwrt","immortalwrt","kwrt") and target!="x86/64" and profile_file_choices(images):
        available=profile_file_choices(images)
    elif source in ("openwrt","immortalwrt") and target!="x86/64" and simple_profile_choices(images):
        available=PROFILE_TYPES
    else:
        raise ValueError("Image selection is unavailable for this firmware profile")
    types=value.split(",")
    if len(types)!=len(set(types)) or any(t not in available for t in types):
        raise ValueError("Invalid firmware image selection")
    return tuple(t for t in available if t in types)

def build_groups(types):
    # Share one build whenever both filesystems request identical boot formats.
    groups={}
    for fs in ("ext4","squashfs"):
        boots=tuple(b for b in ("efi","bios") if fs+"-"+b in types)
        if boots:
            groups.setdefault(boots,[]).append(fs)
    out=[tuple(fs+"-"+b for fs in filesystems for b in boots) for boots,filesystems in groups.items()]
    if "rootfs-tar" in types:
        if out:out[0]=out[0]+("rootfs-tar",)
        else:out=[("rootfs-tar",)]
    return out

def set_config(folder,types,source,target):
    folder=Path(folder)
    cfg=folder/".config"
    if any(t.startswith("ext4-") for t in types) and source=="kwrt":
        enable_kwrt_ext4(folder,source,target,{"rootfsAutoExpand":"1"})
    text=cfg.read_text()
    flags={"CONFIG_TARGET_ROOTFS_EXT4FS":any(t.startswith("ext4-") for t in types),
           "CONFIG_TARGET_ROOTFS_SQUASHFS":any(t.startswith("squashfs-") for t in types),
           "CONFIG_GRUB_IMAGES":any(t.endswith("-bios") for t in types),
           "CONFIG_GRUB_EFI_IMAGES":any(t.endswith("-efi") for t in types)}
    # Disable auxiliary image generation; retain the kernel and image metadata required by recipes.
    for key in ("CONFIG_TARGET_ROOTFS_TARGZ","CONFIG_TARGET_ROOTFS_CPIOGZ","CONFIG_TARGET_ROOTFS_INITRAMFS",
                "CONFIG_TARGET_ROOTFS_EROFS","CONFIG_TARGET_ROOTFS_JFFS2","CONFIG_TARGET_ROOTFS_JFFS2_NAND",
                "CONFIG_TARGET_ROOTFS_UBIFS","CONFIG_ISO_IMAGES","CONFIG_VDI_IMAGES","CONFIG_VMDK_IMAGES","CONFIG_VHDX_IMAGES"):
        flags[key]=key=="CONFIG_TARGET_ROOTFS_TARGZ" and "rootfs-tar" in types
    for key,on in flags.items():
        text=re.sub(rf"(?m)^(?:{re.escape(key)}=.*|# {re.escape(key)} is not set)\n?","",text)
        text+=key+"=y\n" if on else "# "+key+" is not set\n"
    cfg.write_text(text)

def image_kind(name):
    if re.search(r"-(?:rootfs|targz-rootfs)\.tar\.gz$",name):return "rootfs-tar"
    for fmt in VM_TYPES:
        if name.endswith("."+fmt):return fmt
    m=re.search(r"-(ext4|squashfs)-combined(-efi)?\.img(?:\.gz)?$",name)
    return m[1]+("-efi" if m[2] else "-bios") if m else None

def validate_generated(folder,types):
    actual={image_kind(p.name) for p in Path(folder).rglob("*") if p.is_file() and not p.is_symlink()}
    if actual-{None}!=set(types):
        raise ValueError("Native ImageBuilder did not produce exactly the requested combined images")

def retain_profile_files(folder,types,profile_images):
    """Match selected IDs to upstream profile names, never to untrusted client paths."""
    available=profile_file_choices(profile_images)
    if not types or any(t not in available for t in types) or len(types)!=len(set(types)):
        raise ValueError("Invalid profile file selection")
    image_map={"file-"+image["sha256"][:20].lower():image["name"] for image in profile_images
       if isinstance(image,dict) and isinstance(image.get("sha256"),str)
       and "file-"+image["sha256"][:20].lower() in available}
    expected={image_map[id] for id in types}
    if len(expected)!=len(types):raise ValueError("Ambiguous selected profile firmware filenames")
    files=[path for path in Path(folder).rglob("*")
           if path.is_file() and not path.is_symlink() and BOARD_FILE_SUFFIX.search(path.name)]
    for name in expected:
        if sum(path.name==name for path in files)!=1:
            raise ValueError("ImageBuilder did not produce exactly the selected profile file")
    for path in files:
        if path.name not in expected:path.unlink()

def retain_profile_images(folder,types,profile_images):
    """Publish only explicitly requested board-specific images after native generation.

    ImageBuilder may need to produce multiple images internally. Fail closed if
    an expected upstream filename is missing or duplicated.
    """
    if not types or set(types)-set(PROFILE_TYPES) or not simple_profile_choices(profile_images):
        raise ValueError("Invalid profile firmware selection")
    expected={image["name"] for image in profile_images if image["type"] in types}
    if len(expected)!=len(types):raise ValueError("Ambiguous requested profile image names")
    files=[p for p in Path(folder).rglob("*") if p.is_file() and not p.is_symlink() and IMAGE.search(p.name)]
    for name in expected:
        if sum(p.name==name for p in files)!=1:
            raise ValueError("ImageBuilder did not produce exactly the requested profile firmware")
    for path in files:
        if path.name not in expected:path.unlink()

FWTOOL_TRAILER=struct.Struct(">4sIB3sI")
DISK_CHUNK=1024*1024
MAX_RAW_DISK_BYTES=2*1024**3


def gzip_disk_payload_length(stream):
    # fwtool adds the metadata and optional signature after the gzip member.
    end=stream.seek(0,2)
    while end>=FWTOOL_TRAILER.size:
        stream.seek(end-FWTOOL_TRAILER.size)
        magic,_,kind,padding,length=FWTOOL_TRAILER.unpack(stream.read(FWTOOL_TRAILER.size))
        if magic!=b"FWx0":
            break
        if kind not in (0,1) or padding!=b"\0\0\0" or not FWTOOL_TRAILER.size<length<end:
            raise ValueError("Invalid OpenWrt image metadata trailer")
        end-=length
    stream.seek(0)
    return end


def write_raw_disk(source,raw):
    size=0
    with source.open("rb") as stream,raw.open("wb") as output:
        compressed=source.name.endswith(".gz")
        remaining=gzip_disk_payload_length(stream) if compressed else stream.seek(0,2)
        stream.seek(0)
        decoder=zlib.decompressobj(16+zlib.MAX_WBITS) if compressed else None
        while remaining:
            chunk=stream.read(min(remaining,DISK_CHUNK))
            if not chunk:
                raise ValueError("Truncated raw disk input")
            remaining-=len(chunk)
            while chunk:
                data=decoder.decompress(chunk,DISK_CHUNK) if decoder else chunk
                chunk=decoder.unconsumed_tail if decoder and not decoder.eof else b""
                size+=len(data)
                if size>MAX_RAW_DISK_BYTES:
                    raise ValueError("Raw disk exceeds conversion limit")
                output.write(data)
            if decoder and decoder.eof and (decoder.unused_data or remaining):
                raise ValueError("Unexpected data after gzip disk member")
        if decoder and not decoder.eof:
            raise ValueError("Truncated gzip disk member")
    return size


def convert_virtual_disks(staged,types):
    # Convert the verified generated raw EFI disk. Do not accept user file paths.
    import subprocess,tempfile,json
    requested=[t for t in VM_TYPES if t in types]
    if not requested:return
    staged=Path(staged)
    sources=[p for p in staged.iterdir() if p.is_file() and not p.is_symlink() and image_kind(p.name)=="ext4-efi"]
    if len(sources)!=1:raise ValueError("Expected one generated ext4 EFI disk")
    src=sources[0]
    with tempfile.TemporaryDirectory(dir=staged.parent) as tmp:
        raw=Path(tmp)/"disk.raw"
        size=write_raw_disk(src,raw)
        for fmt in requested:
            stem=re.sub(r"\.img(?:\.gz)?$","",src.name)
            dest=staged/(stem+"."+fmt)
            command=["qemu-img","convert","-f","raw","-O",fmt]
            if fmt=="vmdk":command+=["-o","subformat=streamOptimized"]
            if fmt=="vhdx":command+=["-o","subformat=dynamic"]
            subprocess.run(command+[str(raw),str(dest)],check=True,timeout=300)
            info=json.loads(subprocess.check_output(["qemu-img","info","--output=json","-f",fmt,str(dest)],timeout=30))
            if info.get("format")!=fmt or info.get("virtual-size")!=size:raise ValueError("Converted virtual disk metadata mismatch")
            if dest.stat().st_size>512*1024**2:raise ValueError("Virtual disk exceeds artifact upload limit")
        if "ext4-efi" not in types:src.unlink()
