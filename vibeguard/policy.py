from .core import digest
import json
from datetime import datetime, timezone
from .scanners import NAMES
from .checks import CONTROLS

def report_id(report):
    return digest(json.dumps({k:v for k,v in report.items() if k not in {"gate","report_id","advice","created_at"}},sort_keys=True,separators=(",",":")).encode())

def evaluate(report, attestations=None, required_scanners=NAMES):
    """Fail closed; controls require explicit human review, even with markers."""
    attestations=attestations or {}
    keys=set()
    if attestations.get("report_id")==report_id(report):
        try:
            expiry=datetime.fromisoformat(attestations.get("expires_at",""))
            if expiry>datetime.now(timezone.utc):
                keys={k for k,v in attestations.get("controls",{}).items() if isinstance(v,str) and v.strip()}
        except (ValueError,TypeError,AttributeError): pass
    blockers=[]; pending=[]
    if report.get("schema_version")!=1 or report.get("report_id")!=report_id(report):
        blockers.append("Invalid or modified report digest")
    if not report.get("inventory",{}).get("files"):
        blockers.append("No eligible source files were scanned")
    expected={"CONTROL-"+key for group in CONTROLS.values() for key,_,_ in group}
    supplied={f.get("id") for f in report.get("findings",[])}
    if not expected<=supplied:
        blockers.append("Required control records missing")
    for name in required_scanners:
        if report.get("scanners",{}).get(name,{}).get("status")!="completed":
            blockers.append("Required scanner not completed: "+name)
    for f in report.get("findings",[]):
        if f["status"]=="finding" and f["severity"] in {"high","critical"}:
            blockers.append(f["id"]+" "+f["path"]+":"+str(f["line"]))
        if (f["id"].startswith("CONTROL-") or f["id"]=="INVENTORY_LIMIT") and f["id"] not in keys:
            pending.append(f["id"])
    if set(report.get("categories",[])) != {"architecture","security","database","devops","quality"}:
        blockers.append("Partial audit cannot authorize production")
    if report.get("inventory",{}).get("truncated") or report.get("inventory",{}).get("skipped"):
        blockers.append("Incomplete inventory; inspect unscanned files")
    return {"status":"blocked" if blockers or pending else "eligible_for_human_release_review",
            "blockers":blockers,"unreviewed_controls":sorted(set(pending)),
            "note":"Not a deployment authorization or security guarantee."}
