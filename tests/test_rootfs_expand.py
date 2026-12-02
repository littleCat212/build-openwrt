import sys,unittest,tempfile,os,subprocess,shutil
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
from customization import validate_settings,validate_target_settings,validate_feature_packages,overlay_customization
class ExpansionTests(unittest.TestCase):
    def test_validation(self):
        settings=validate_settings({"rootfsAutoExpand":"1"})
        validate_target_settings(settings,"kwrt","x86/64")
        with self.assertRaises(ValueError):validate_target_settings(settings,"kwrt","mediatek/filogic")
        with self.assertRaises(ValueError):validate_feature_packages(settings,{"parted"})
        validate_feature_packages(settings,{"parted","partx-utils","resize2fs"})
    @unittest.skipUnless(os.name=="posix","Linux image overlay symlink test")
    def test_overlay(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            overlay_customization(root,{"rootfsAutoExpand":"1"})
            path=root/"etc/init.d/rustwrt-rootfs-expand"
            self.assertEqual(path.read_bytes(),(ROOT/"tools/rootfs-expand.sh").read_bytes())
            self.assertTrue(path.stat().st_mode&0o111)
            self.assertTrue((root/"etc/rc.d/S99rustwrt-rootfs-expand").is_symlink())
    @unittest.skipUnless(shutil.which("sh") and shutil.which("awk") and os.name=="posix","POSIX shell test")
    def test_geometry(self):
        script=ROOT/"tools/rootfs-expand.sh"
        subprocess.run(["sh","-n",str(script)],check=True)
        header="BYT;\n/dev/vda:1073741824B:virtblk:512:512:gpt:disk:;\n"
        good=header+"1:1048576B:2097151B:1048576B:fat16::;\n2:2097152B:104857599B:102760448B:ext4::;\n"
        def run(s,maxend=0):return subprocess.run(["sh","-c",'. "$1"; safe_table 2097152 102760448 1073741824 "$2"',"test",str(script),str(maxend)],input=s,text=True).returncode
        self.assertEqual(run(good),0)
        self.assertNotEqual(run(good,104857599),0)
        self.assertNotEqual(run(good+"3:209715200B:314572799B:104857600B:ext4::;\n"),0)
        self.assertNotEqual(run(good.replace("2097152B:104857599B","4194304B:104857599B")),0)
        self.assertNotEqual(run(good.replace("104857599B","104857598B")),0)
        self.assertNotEqual(run(good.replace(":gpt:",":loop:")),0)
    def test_manual_target(self):
        with self.assertRaises(ValueError):validate_settings({"rootfsExpandSize":"128","rootfsSize":"128","rootfsAutoExpand":"1"})
        self.assertEqual(validate_settings({"rootfsExpandSize":"29500"}),{"rootfsExpandSize":"29500","rootfsSize":"256","rootfsAutoExpand":"1"})
        for v in ("127","128","255","16777217","-1","1e4"):
            with self.assertRaises(ValueError):validate_settings({"rootfsExpandSize":v})
        self.assertEqual(validate_settings({"rootfsExpandSize":"29500","rootfsSize":"512"})["rootfsSize"],"512")
        for value in ("255","1025","4096"):
            with self.assertRaises(ValueError):validate_settings({"rootfsSize":value})
        with self.assertRaises(ValueError):validate_settings({"rootfsExpandSize":"256","rootfsSize":"512"})
    @unittest.skipUnless(os.name=="posix","Linux shell test")
    def test_manual_geometry(self):
        script=ROOT/"tools/rootfs-expand.sh"
        def run(want,total,logical=512):
            return subprocess.run(["sh","-c",'. "$1"; manual_end "$2" 65536 262144 "$3" "$4"',"test",str(script),str(want),str(total),str(logical)],capture_output=True,text=True)
        self.assertEqual(run(29500,62500000).stdout.strip(),str(65536+29500*2048-1))
        self.assertEqual(run(29500,62500000,4096).stdout.strip(),str((65536+29500*2048)//8-1))
        self.assertNotEqual(run(29500,1000000).returncode,0)
        self.assertNotEqual(run(127,62500000).returncode,0)
