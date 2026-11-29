"""Enable native ext4 output in verified Kwrt x86/64 ImageBuilder only."""
import re
from pathlib import Path

def enable_kwrt_ext4(folder, source, target, settings):
    if source != "kwrt" or target != "x86/64" or settings.get("rootfsAutoExpand") != "1":
        return False
    folder = Path(folder)
    config = folder / ".config"
    image = folder / "include/image.mk"
    tool = folder / "staging_dir/host/bin/make_ext4fs"
    kernels = list(folder.glob("build_dir/target-*/linux-x86_64/linux-*/.config"))
    if not (config.is_file() and image.is_file() and tool.is_file() and len(kernels) == 1):
        raise ValueError("Kwrt ImageBuilder lacks native ext4 build prerequisites")
    kernel = kernels[0].read_text()
    if not re.search(r"(?m)^CONFIG_EXT4_FS=y$", kernel):
        raise ValueError("Kwrt kernel does not support built-in ext4 root")
    if "define Image/mkfs/ext4" not in image.read_text():
        raise ValueError("Kwrt ImageBuilder lacks native ext4 recipe")
    text = config.read_text()
    # Enable the native recipe, retaining existing squashfs/targz/boot settings.
    for key, value in {"CONFIG_TARGET_ROOTFS_EXT4FS":"y",
                       "CONFIG_TARGET_EXT4_BLOCKSIZE":"4096",
                       "CONFIG_TARGET_EXT4_RESERVED_PCT":"0",
                       "CONFIG_TARGET_EXT4_JOURNAL":"y"}.items():
        pattern = rf"(?m)^(?:{re.escape(key)}=.*|# {re.escape(key)} is not set)$"
        text = re.sub(pattern, "", text).rstrip() + "\n" + key + "=" + value + "\n"
    config.write_text(text)
    return True

def require_ext4_images(folder):
    files = [p.name for p in Path(folder).rglob("*") if p.is_file() and not p.is_symlink()]
    for suffix in ("ext4-combined.img", "ext4-combined-efi.img"):
        if not any(name.endswith(suffix) or name.endswith(suffix+".gz") for name in files):
            raise ValueError("Requested Kwrt ext4 expansion image was not produced: " + suffix)
