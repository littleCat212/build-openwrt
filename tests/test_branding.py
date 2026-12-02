import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from branding import export_images


class BrandingTests(unittest.TestCase):
    def test_export_preserves_generated_fip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            stage=root/"stage"
            out=root/"out"
            stage.mkdir()
            out.mkdir()
            name="openwrt-24.10.8-mediatek-filogic-abt_asr3000-bl31-uboot.fip"
            content=b"fixture FIP bytes"
            (stage/name).write_bytes(content)
            image,=export_images(stage,out)
            self.assertEqual(image["upstreamGeneratedPath"],name)
            self.assertEqual((out/image["path"]).read_bytes(),content)
            self.assertEqual(image["sha256"],hashlib.sha256(content).hexdigest())
            self.assertIn(image["sha256"]+"  "+image["path"],(out/"SHA256SUMS").read_text())
