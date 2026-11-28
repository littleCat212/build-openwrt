"""Enforce the shared firmware selector policy at build time."""
import json,re
from pathlib import Path
POLICY=json.loads((Path(__file__).resolve().parents[1]/"public/package-policy.json").read_text(encoding="utf8"))

PROTECTED_PATTERNS=[re.compile(p) for p in POLICY["protectedPatterns"]]
def canonical(name):
    return POLICY["abiAliases"].get(name,name)
def is_protected(name):
    name=canonical(name)
    return name in POLICY["protected"] or any(p.search(name) for p in PROTECTED_PATTERNS)
def system_required(defaults):
    groups={n for g in POLICY["groups"] for n in g["members"]}
    queue=list({canonical(p) for p in defaults if is_protected(p) or canonical(p) in groups});seen=set(queue);required=set()
    for p in queue:
        for dep in POLICY["systemRequires"].get(p,[]):
            required.add(dep)
            if dep not in seen:seen.add(dep);queue.append(dep)
    return required

def profile_policy_defaults(defaults,source,version,target):
    roots=set(defaults)|system_required(defaults)
    rules=POLICY["targetRequires"].get("/".join((source,version,target)),{})
    return list(dict.fromkeys([*defaults,*(p for parent,children in rules.items() if parent in roots for p in children)]))

LUCI=POLICY["luciPolicy"]
def is_luci(name):
    return name=="luci" or name.startswith("luci-")
def webserver_family(name):
    return next((key for key,names in LUCI["backends"].items() if name in names),"")

def webserver_mode(selected):
    if {"luci-nginx","luci-ssl-nginx"}&selected:return "nginx"
    if {"lighttpd","lighttpd-mod-cgi"}<=selected:return "lighttpd"
    return "uhttpd"

def dependencies(name):
    return POLICY["requires"].get(canonical(name),["luci-base"] if name.startswith(("luci-app-","luci-mod-","luci-theme-")) else [])

def validate_selection(defaults,changes):
    base=set(defaults)
    selected=set(base)
    seen={}
    removed=set()
    for token in changes.split():
        remove=token.startswith("-")
        name=token[1:] if remove else token
        if name in seen and seen[name]!=remove:
            raise ValueError("Contradictory selection: "+name)
        seen[name]=remove
        if remove:
            selected.discard(name)
            removed.add(name)
        else:selected.add(name)
    queue=list(selected)
    for name in queue:
        for dep in dependencies(name):
            if dep not in selected:
                selected.add(dep)
                queue.append(dep)
    errors=[]
    effective={canonical(p) for p in selected}
    for p in sorted({canonical(n) for n in base if is_protected(n)}|system_required(base)):
        if p not in effective:errors.append(p+" is an essential default package")
    for g in POLICY["groups"]:
        members=set(g["members"])
        chosen=effective&members
        if len(chosen)>1:errors.append(g["label"]+" conflict: "+", ".join(sorted(chosen)))
        if {canonical(p) for p in base}&members and not chosen:errors.append(g["label"]+" requires a replacement package")
    if any(is_luci(p) for p in selected):
        mode=webserver_mode(selected)
        if mode in ("nginx","lighttpd") and any(webserver_family(p) not in ("",mode) for p in selected):errors.append("LuCI web server conflict")
        if "lighttpd-mod-proxy" in selected or "lighttpd" in selected and mode!="lighttpd":errors.append("Legacy lighttpd proxy is not supported")
        if mode=="lighttpd" and not set(LUCI["directLighttpd"])<=selected:errors.append("lighttpd requires the direct LuCI CGI package set")
        for p in sorted(base):
            family=webserver_family(p)
            if p in LUCI["core"]+LUCI["web"] and (not family or family==mode) and p not in selected:errors.append(p+" is required while LuCI is enabled")
        if mode!="lighttpd" and base.intersection(LUCI["collections"]) and not selected.intersection(LUCI["collections"]):errors.append("LuCI requires a web interface collection")
        if any(p.startswith("luci-theme-") for p in base) and not any(p.startswith("luci-theme-") for p in selected):errors.append("LuCI requires a theme")
    for a,b in POLICY["conflicts"]:
        if {a,b}<=selected:errors.append(a+" conflicts with "+b)
    for dep in sorted(p for p in removed if canonical(p) in effective):
        parents=[p for p in selected if dep in dependencies(p)]
        errors.append(dep+" is required by "+", ".join(sorted(parents))+" and cannot be explicitly removed")
    if errors:raise ValueError("; ".join(errors))
    return selected
