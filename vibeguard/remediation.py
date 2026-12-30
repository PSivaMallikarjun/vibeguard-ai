"""MCP may propose only. A separate interactive local CLI applies allowlisted edits."""
from __future__ import annotations
import json, os, tempfile, uuid
from pathlib import Path
from .core import root_path, safe_path, read_regular, digest, write_json

TEMPLATES={
".gitignore":[".env",".env.*","!.env.example","*.pem","*.key","__pycache__/","node_modules/"],
".dockerignore":[".git",".env",".env.*","*.pem","*.key","node_modules",".venv","__pycache__"],
}

def state_dir(root):
    path=Path(os.environ.get("VIBEGUARD_STATE_DIR",str(Path.home()/".vibeguard"))).expanduser().resolve()
    if path.is_relative_to(root) or root.is_relative_to(path):
        raise ValueError("State directory must be separate from project")
    path.mkdir(mode=0o700,parents=True,exist_ok=True)
    if os.name=="posix" and path.stat().st_mode & 0o077: raise ValueError("State directory permissions must be 0700")
    return path

def current(root,target):
    p=safe_path(root,target)
    if not p.exists(): return None
    if p.stat().st_nlink!=1: raise ValueError("Hardlinked file not supported")
    return read_regular(p,128000)

def plan(root,target):
    root=root_path(root)
    if target not in TEMPLATES: raise ValueError("Unsupported remediation")
    old=current(root,target)
    lines=(old or b"").decode("utf-8").splitlines()
    missing=[v for v in TEMPLATES[target] if v not in lines]
    if not missing: return {"status":"no_change","target":target}
    proposal={"id":uuid.uuid4().hex,"project":str(root),"target":target,"before_sha256":digest(old) if old is not None else None,"append_lines":missing}
    write_json(state_dir(root)/(proposal["id"]+".json"),proposal)
    return {"status":"proposed","id":proposal["id"],"target":target,"append_lines":missing,
      "instructions":"Review and apply from a human-controlled terminal with vibeguard apply PROJECT ID. No MCP mutation tool exists. Ignore rules do not remove already tracked secrets."}

def load(root,id):
    root=root_path(root)
    if len(id)!=32 or any(c not in "0123456789abcdef" for c in id): raise ValueError("Invalid proposal ID")
    p=safe_path(state_dir(root),id+".json")
    proposal=json.loads(read_regular(p,128000))
    if proposal.get("id")!=id or proposal.get("project")!=str(root) or proposal.get("target") not in TEMPLATES: raise ValueError("Proposal mismatch")
    if not set(proposal["append_lines"])<=set(TEMPLATES[proposal["target"]]): raise ValueError("Unsupported edit")
    return proposal,p

def apply(root,id,approve):
    root=root_path(root); p,record=load(root,id)
    before=current(root,p["target"])
    if (digest(before) if before is not None else None)!=p["before_sha256"]: raise ValueError("File changed; create a new proposal")
    if not approve(p): return {"status":"declined"}
    now=current(root,p["target"])
    if now!=before: raise ValueError("File changed during review")
    target=safe_path(root,p["target"])
    data=(before or b"")
    if data and not data.endswith(b"\n"): data+=b"\n"
    data+=("\n# VibeGuard production hygiene\n"+"\n".join(p["append_lines"])+"\n").encode()
    if before is None:
        with target.open("xb") as f: f.write(data)
    else:
        fd,tmp=tempfile.mkstemp(prefix=".vibeguard-",dir=root)
        try:
            with os.fdopen(fd,"wb") as f: f.write(data)
            os.chmod(tmp,target.stat().st_mode & 0o777)
            if current(root,p["target"])!=before: raise ValueError("File changed during write")
            os.replace(tmp,target)
        finally:
            if os.path.exists(tmp): os.unlink(tmp)
    record.unlink()
    return {"status":"applied","target":p["target"],"after_sha256":digest(data),"warning":"Review git diff; rescan. Previously tracked credentials must be rotated."}
