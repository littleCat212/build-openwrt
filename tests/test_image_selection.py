import pathlib,sys,tempfile,unittest,itertools
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"tools"))
from image_selection import TYPES,validate_image_types,build_groups,set_config,validate_generated,image_kind,native_types,convert_virtual_disks,uses_ext4,write_raw_disk,FWTOOL_TRAILER
class ImageSelectionTests(unittest.TestCase):
    def test_vm_and_container_selection(self):
        for source in ("openwrt","immortalwrt","kwrt"):
            self.assertEqual(validate_image_types("qcow2,rootfs-tar",source,"x86/64"),("qcow2","rootfs-tar"))
        self.assertEqual(native_types(("vmdk","vhdx","qcow2","rootfs-tar")),("ext4-efi","rootfs-tar"))
        self.assertTrue(uses_ext4(("qcow2",)))
        self.assertFalse(uses_ext4(("rootfs-tar",)))
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);(root/".config").write_text("")
            set_config(root,("rootfs-tar",),"openwrt","x86/64")
            self.assertIn("CONFIG_TARGET_ROOTFS_TARGZ=y",(root/".config").read_text())
            (root/"rustwrt-x86-64-generic-rootfs.tar.gz").touch()
            validate_generated(root,("rootfs-tar",))
    def test_openwrt_disk_trailers_and_malformed_input(self):
        import gzip
        def trailer(kind,data):
            return data+FWTOOL_TRAILER.pack(b"FWx0",0,kind,b"\0"*3,len(data)+FWTOOL_TRAILER.size)
        with tempfile.TemporaryDirectory() as tmp:
            src=pathlib.Path(tmp)/"test.img.gz"
            raw=pathlib.Path(tmp)/"test.raw"
            disk=b"OpenWrt fixture"+b"\0"*(3*1024**2)
            member=gzip.compress(disk)
            src.write_bytes(member+trailer(1,b"metadata")+trailer(0,b"signature"))
            self.assertEqual(write_raw_disk(src,raw),len(disk))
            self.assertEqual(raw.read_bytes(),disk)
            for invalid in (member[:-4],member+b"trailing garbage",member+trailer(4,b"unknown")):
                src.write_bytes(invalid)
                with self.subTest(invalid=invalid[-16:]),self.assertRaises(ValueError):
                    write_raw_disk(src,raw)

    def test_real_vm_conversion(self):
        import shutil,gzip,subprocess
        if not shutil.which("qemu-img"):self.skipTest("qemu-img unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);src=root/"fixture-ext4-combined-efi.img.gz";raw=root.parent/(root.name+"-raw")
            data=b"fixture"+b"\0"*(1048576-7)
            with gzip.open(src,"wb") as out:out.write(data)
            try:
                raw.write_bytes(data)
                convert_virtual_disks(root,("vmdk","vhdx","qcow2"))
                validate_generated(root,("vmdk","vhdx","qcow2"))
                for fmt in ("vmdk","vhdx","qcow2"):
                    dest=next(root.glob("*."+fmt))
                    subprocess.run(["qemu-img","compare","-f","raw","-F",fmt,str(raw),str(dest)],check=True,timeout=30)
            finally:raw.unlink(missing_ok=True)
    def test_all_combinations(self):
        for n in range(1,5):
            for types in itertools.combinations(TYPES,n):
                groups=build_groups(types)
                self.assertEqual(set(t for g in groups for t in g),set(types))
                self.assertLessEqual(len(groups),2)
                for group in groups:
                    self.assertEqual(len(group),len({t.split("-")[0] for t in group})*len({t.split("-")[1] for t in group}))
    def test_validation(self):
        self.assertEqual(validate_image_types("squashfs-bios,ext4-efi","kwrt","x86/64"),("ext4-efi","squashfs-bios"))
        for bad in ("all","ext4-efi,ext4-efi","ext4-efi,","bad"):
            with self.assertRaises(ValueError):validate_image_types(bad,"kwrt","x86/64")
        with self.assertRaises(ValueError):validate_image_types("ext4-efi","kwrt","mediatek/filogic")
    def test_exact_arm64_efi_profile(self):
        context=("openwrt","armsr/armv8","24.10.8","generic")
        self.assertEqual(validate_image_types("squashfs-efi,ext4-efi",*context),("ext4-efi","squashfs-efi"))
        with self.assertRaises(ValueError):validate_image_types("ext4-bios",*context)
        self.assertEqual(validate_image_types("ext4-efi","openwrt","armsr/armv8","25.12.6","generic"),("ext4-efi",))
        with self.assertRaises(ValueError):validate_image_types("ext4-efi","openwrt","armsr/armv8","25.12.5","generic")

    def test_config_disables_unselected_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);cfg=root/".config"
            cfg.write_text("CONFIG_GRUB_IMAGES=y\nCONFIG_GRUB_EFI_IMAGES=y\nCONFIG_TARGET_ROOTFS_EXT4FS=y\nCONFIG_TARGET_ROOTFS_SQUASHFS=y\nCONFIG_TARGET_ROOTFS_TARGZ=y\nCONFIG_ISO_IMAGES=y\nCONFIG_KERNEL_PARTSIZE=64\n")
            set_config(root,("ext4-efi",),"openwrt","x86/64")
            t=cfg.read_text()
            for k in ("CONFIG_GRUB_IMAGES","CONFIG_TARGET_ROOTFS_SQUASHFS","CONFIG_TARGET_ROOTFS_TARGZ","CONFIG_ISO_IMAGES"):
                self.assertIn("# "+k+" is not set",t)
            self.assertIn("CONFIG_TARGET_ROOTFS_EXT4FS=y",t)
            self.assertIn("CONFIG_GRUB_EFI_IMAGES=y",t)
            self.assertIn("CONFIG_KERNEL_PARTSIZE=64",t)
    def test_exact_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            (root/"kwrt-x86-64-ext4-combined-efi.img.gz").touch()
            validate_generated(root,("ext4-efi",))
            (root/"kwrt-x86-64-squashfs-combined.img.gz").touch()
            with self.assertRaises(ValueError):validate_generated(root,("ext4-efi",))
            validate_generated(root,("ext4-efi","squashfs-bios"))
    def test_native_board_pair_strict_publication(self):
        from image_selection import simple_profile_choices,retain_profile_images
        names={
            "factory":"immortalwrt-25.12.2-ramips-mt7621-xiaomi_mi-router-3-pro-squashfs-factory.bin",
            "sysupgrade":"immortalwrt-25.12.2-ramips-mt7621-xiaomi_mi-router-3-pro-squashfs-sysupgrade.bin",
            "kernel":"immortalwrt-25.12.2-ramips-mt7621-xiaomi_mi-router-3-pro-initramfs-kernel.bin",
        }
        meta=[{"type":kind,"name":name} for kind,name in names.items()]
        self.assertEqual(simple_profile_choices(meta),("factory","sysupgrade"))
        ctx=("immortalwrt","ramips/mt7621","25.12.2","xiaomi_mi-router-3-pro")
        self.assertEqual(validate_image_types("sysupgrade,factory",*ctx,images=meta),("factory","sysupgrade"))
        self.assertEqual(validate_image_types("sysupgrade",*ctx,images=meta),("sysupgrade",))
        for bad in ("ext4-efi","kernel","factory,factory","factory,sysupgrade,other"):
            with self.assertRaises(ValueError):validate_image_types(bad,*ctx,images=meta)
        for invalid in (meta+[{"type":"sdcard","name":"fixture.img.gz"}],
                        meta+[meta[0]],meta[:1],meta[:2]+[{"type":"kernel","name":"fixture.bin"},{"type":"factory","name":"fixture-nand-factory.bin"}]):
            with self.assertRaises(ValueError):validate_image_types("factory",*ctx,images=invalid)
        with self.assertRaises(ValueError):validate_image_types("factory","kwrt","ramips/mt7621","25.12","xiaomi_mi-router-3-pro",images=meta)
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            for name in names.values():(root/name).write_bytes(b"firmware")
            (root/"firmware.manifest").write_text("metadata")
            retain_profile_images(root,("sysupgrade",),meta)
            self.assertEqual(sorted(p.name for p in root.iterdir()),["firmware.manifest",names["sysupgrade"]])
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);(root/names["factory"]).touch()
            with self.assertRaisesRegex(ValueError,"did not produce"):
                retain_profile_images(root,("sysupgrade",),meta)
            self.assertTrue((root/names["factory"]).exists())
class BoardFileSelectionTests(unittest.TestCase):
    def test_verified_file_selection_and_strict_output_filter(self):
        from image_selection import profile_file_choices,retain_profile_files
        images=[
            {"type":"kernel","name":"router-initramfs-kernel.bin","sha256":"b"*64},
            {"type":"sysupgrade","name":"router-squashfs-sysupgrade.bin","sha256":"a"*64},
            {"type":"preloader.bin","name":"router-emmc-preloader.bin","sha256":"c"*64},
            {"type":"bl31-uboot.fip","name":"router-emmc-bl31-uboot.fip","sha256":"d"*64},
        ]
        choices=profile_file_choices(images)
        self.assertEqual(len(choices),4)
        ctx=("openwrt","mediatek/filogic","25.12.6","router")
        self.assertEqual(validate_image_types(",".join(choices[:2]),*ctx,images=images),choices[:2])
        for wrong in ("factory","file-"+"f"*20,"file-"+"a"*20+","+"file-"+"a"*20):
            with self.assertRaises(ValueError):validate_image_types(wrong,*ctx,images=images)
        self.assertEqual(profile_file_choices(images+[images[0]]).__len__(),3)
        self.assertEqual(profile_file_choices([dict(x,sha256="") for x in images]),())
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            for image in images:(root/image["name"]).write_bytes(b"firmware")
            (root/"build.manifest").write_text("metadata")
            retain_profile_files(root,(choices[1],),images)
            remaining=sorted(p.name for p in root.iterdir())
            self.assertEqual(remaining,["build.manifest",images[0]["name"]] if choices[1]=="file-"+"b"*20 else
                             ["build.manifest",next(i["name"] for i in images if i["sha256"][:20]==choices[1][5:])])
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            (root/images[1]["name"]).write_bytes(b"not selected")
            with self.assertRaisesRegex(ValueError,"did not produce"):
                retain_profile_files(root,("file-"+"b"*20,),images)
            self.assertTrue((root/images[1]["name"]).exists())
    def test_single_file_and_unsafe_names(self):
        from image_selection import profile_file_choices
        good={"type":"sysupgrade","name":"router-squashfs-sysupgrade.bin","sha256":"e"*64}
        self.assertEqual(profile_file_choices([good]),("file-"+"e"*20,))
        for name in ("../escape.bin","/etc/passwd","unsafe name.bin","firmware.exe"):
            self.assertEqual(profile_file_choices([dict(good,name=name)]),())

if __name__=="__main__":unittest.main()
