"""Install PKGMGR by default only on exact accepted firmware/native-engine tuples."""
import json
from pathlib import Path
MATRIX=json.loads((Path(__file__).resolve().parents[1]/"public/pkgmgr-defaults.json").read_text(encoding="utf-8"))
def pkgmgr_defaults(source,version,target,arch=None):
    row=next((r for r in MATRIX["targets"] if (r["source"],r["version"],r["target"])==(source,version,target) and (not arch or arch==r["arch"])),None)
    return list(row["packages"]) if row else []
def with_pkgmgr_defaults(changes,source,version,target,arch=None):
    tokens=changes.split()
    names={n.removeprefix("-") for n in tokens}
    if "rustwrt-pkgmgr" not in names or "rustwrt-pkgmgr" in tokens:
        tokens.extend(n for n in pkgmgr_defaults(source,version,target,arch) if n not in names)
    return " ".join(dict.fromkeys(tokens))
def validate_pkgmgr_selection(selection,source,version,target,arch=None):
    packages=pkgmgr_defaults(source,version,target,arch)
    if packages and packages[0] in selection and packages[1] not in selection:
        raise ValueError(packages[0]+" requires "+packages[1]+" on this firmware")
