"""Constrain native x86 ImageBuilder output to explicitly requested image types."""
import re
from pathlib import Path
from kwrt_ext4 import enable_kwrt_ext4

TYPES=("ext4-efi","ext4-bios","squashfs-efi","squashfs-bios")
def validate_image_types(value,source,target):
    if not value:
        return ()
    if source not in ("openwrt","immortalwrt","kwrt") or target!="x86/64":
        raise ValueError("Image selection is limited to native x86/64")
    types=value.split(",")
    if len(types)!=len(set(types)) or any(t not in TYPES for t in types):
        raise ValueError("Invalid firmware image selection")
    return tuple(t for t in TYPES if t in types)

def build_groups(types):
    # Share one build whenever both filesystems request identical boot formats.
    groups={}
    for fs in ("ext4","squashfs"):
        boots=tuple(b for b in ("efi","bios") if fs+"-"+b in types)
        if boots:
            groups.setdefault(boots,[]).append(fs)
    return [tuple(fs+"-"+b for fs in filesystems for b in boots) for boots,filesystems in groups.items()]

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
        flags[key]=False
    for key,on in flags.items():
        text=re.sub(rf"(?m)^(?:{re.escape(key)}=.*|# {re.escape(key)} is not set)\n?","",text)
        text+=key+"=y\n" if on else "# "+key+" is not set\n"
    cfg.write_text(text)

def image_kind(name):
    m=re.search(r"-(ext4|squashfs)-combined(-efi)?\.img(?:\.gz)?$",name)
    return m[1]+("-efi" if m[2] else "-bios") if m else None

def validate_generated(folder,types):
    actual={image_kind(p.name) for p in Path(folder).rglob("*") if p.is_file() and not p.is_symlink()}
    if actual-{None}!=set(types):
        raise ValueError("Native ImageBuilder did not produce exactly the requested combined images")
