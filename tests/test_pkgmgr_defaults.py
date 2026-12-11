import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"tools"))
from pkgmgr_defaults import pkgmgr_defaults,with_pkgmgr_defaults,validate_pkgmgr_selection
class PkgmgrDefaultsTests(unittest.TestCase):
    def test_exact_engines(self):
        self.assertEqual(pkgmgr_defaults("openwrt","24.10.8","x86/64","x86_64"),["rustwrt-pkgmgr","rustwrt-pkgmgr-apk"])
        self.assertEqual(pkgmgr_defaults("openwrt","25.12.6","x86/64","x86_64"),["rustwrt-pkgmgr","rustwrt-pkgmgr-opkg"])
    def test_no_unverified_fallback(self):
        for ctx in [("immortalwrt","25.12.6","x86/64","x86_64"),("kwrt","25.12","x86/64","x86_64"),("openwrt","25.12.5","x86/64","x86_64"),("openwrt","25.12.6","armsr/armv8","aarch64_generic"),("openwrt","25.12.6","x86/64","aarch64_generic")]:
            self.assertEqual(pkgmgr_defaults(*ctx),[])
            self.assertEqual(with_pkgmgr_defaults("curl",*ctx),"curl")
    def test_defaults_idempotent_and_optout(self):
        ctx=("openwrt","25.12.6","x86/64","x86_64")
        expected="curl rustwrt-pkgmgr rustwrt-pkgmgr-opkg"
        self.assertEqual(with_pkgmgr_defaults("curl",*ctx),expected)
        self.assertEqual(with_pkgmgr_defaults(expected,*ctx),expected)
        self.assertEqual(with_pkgmgr_defaults("-rustwrt-pkgmgr curl",*ctx),"-rustwrt-pkgmgr curl")
        self.assertEqual(with_pkgmgr_defaults("-rustwrt-pkgmgr -rustwrt-pkgmgr-opkg",*ctx),"-rustwrt-pkgmgr -rustwrt-pkgmgr-opkg")
    def test_missing_native_engine_rejected(self):
        ctx=("openwrt","25.12.6","x86/64","x86_64")
        with self.assertRaisesRegex(ValueError,"requires rustwrt-pkgmgr-opkg"):
            validate_pkgmgr_selection({"rustwrt-pkgmgr"},*ctx)
        validate_pkgmgr_selection({"rustwrt-pkgmgr","rustwrt-pkgmgr-opkg"},*ctx)
        validate_pkgmgr_selection(set(),*ctx)
if __name__=="__main__":unittest.main()
