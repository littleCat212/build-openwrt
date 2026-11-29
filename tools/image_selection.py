"""Constrain native x86 ImageBuilder output to explicitly requested image types."""
import re
from pathlib import Path
from kwrt_ext4 import enable_kwrt_ext4

TYPES=("ext4-efi","ext4-bios","squashfs-efi","squashfs-bios")
VM_TYPES=("vmdk","vhdx","qcow2")
OUTPUT_TYPES=TYPES+VM_TYPES+("rootfs-tar",)
def native_types(types):
    requested=set(types)
    if requested.intersection(VM_TYPES):requested.add("ext4-efi")
    return tuple(t for t in TYPES if t in requested)+(("rootfs-tar",) if "rootfs-tar" in requested else ())
def uses_ext4(types):return any(t.startswith("ext4-") or t in VM_TYPES for t in types)
def validate_image_types(value,source,target):
    if not value:
        return ()
    if source not in ("openwrt","immortalwrt","kwrt") or target!="x86/64":
        raise ValueError("Image selection is limited to native x86/64")
    types=value.split(",")
    if len(types)!=len(set(types)) or any(t not in OUTPUT_TYPES for t in types):
        raise ValueError("Invalid firmware image selection")
    return tuple(t for t in OUTPUT_TYPES if t in types)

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


def convert_virtual_disks(staged,types):
    # Convert the verified generated raw EFI disk. Do not accept user file paths.
    import gzip,shutil,subprocess,tempfile,json
    requested=[t for t in VM_TYPES if t in types]
    if not requested:return
    staged=Path(staged)
    sources=[p for p in staged.iterdir() if p.is_file() and not p.is_symlink() and image_kind(p.name)=="ext4-efi"]
    if len(sources)!=1:raise ValueError("Expected one generated ext4 EFI disk")
    src=sources[0]
    with tempfile.TemporaryDirectory(dir=staged.parent) as tmp:
        raw=Path(tmp)/"disk.raw"
        opener=gzip.open if src.name.endswith(".gz") else open
        with opener(src,"rb") as inp,raw.open("wb") as out:
            size=0
            while chunk:=inp.read(1024*1024):
                size+=len(chunk)
                if size>2*1024**3:raise ValueError("Raw disk exceeds conversion limit")
                out.write(chunk)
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
