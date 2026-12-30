"""Run real scanner CLIs against bounded source snapshots, never repo code."""
from __future__ import annotations
import json, os, re, shutil, signal, subprocess, tempfile
from pathlib import Path
from .core import Inventory, make_finding as F

NAMES=("semgrep","gitleaks","trivy")
MAX_RESULT=8_000_000

def _run(args, cwd, timeout, env=None):
    with tempfile.TemporaryFile() as out:
        try:
            p=subprocess.Popen(args,cwd=cwd,stdout=out,stderr=subprocess.DEVNULL,stdin=subprocess.DEVNULL,
                env=env,start_new_session=(os.name=="posix"))
            try: code=p.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                if os.name=="posix": os.killpg(p.pid,signal.SIGKILL)
                else: p.kill()
                p.wait(); return None,None,"timeout"
            out.seek(0); raw=out.read(MAX_RESULT+1)
            if len(raw)>MAX_RESULT: return code,None,"output_limit"
            return code,raw,None
        except OSError: return None,None,"launch_failed"

def _label(value):
    return re.sub(r"[^A-Za-z0-9_.:/@-]","_",str(value))[:120]

def _path(value, scan):
    try:
        p=Path(str(value))
        if p.is_absolute(): p=p.relative_to(scan)
        if ".." in p.parts: return ""
        return str(p)[:240]
    except (ValueError,TypeError): return ""

def _line(value):
    try: return max(0,int(value))
    except (ValueError,TypeError): return 0

def decode(name, payload, scan):
    findings=[]
    if name=="semgrep":
        if not isinstance(payload,dict) or not isinstance(payload.get("results"),list): raise ValueError("bad schema")
        if payload.get("errors"): raise ValueError("semgrep partial failure")
        sev={"ERROR":"high","WARNING":"medium","INFO":"low"}
        for x in payload["results"]:
            findings.append(F(_label(x["check_id"]),"security",sev.get(x.get("extra",{}).get("severity"),"medium"),"finding",
                "Semgrep rule matched","Review implicated code; confirm exploitability and remediate.",_path(x.get("path",""),scan),_line(x.get("start",{}).get("line")),name))
    elif name=="gitleaks":
        if payload is None: payload=[]
        if not isinstance(payload,list): raise ValueError("bad schema")
        for x in payload:
            findings.append(F(_label(x["RuleID"]),"security","high","finding","Potential secret detected (value withheld)",
                "Revoke/rotate real credentials and remove them from source.",_path(x.get("File",""),scan),_line(x.get("StartLine")),name))
    elif name=="trivy":
        if not isinstance(payload,dict) or "SchemaVersion" not in payload: raise ValueError("bad schema")
        severity={"CRITICAL":"critical","HIGH":"high","MEDIUM":"medium","LOW":"low","UNKNOWN":"medium"}
        for target in payload.get("Results") or []:
            path=_path(target.get("Target",""),scan)
            for v in target.get("Vulnerabilities") or []:
                findings.append(F(_label(v["VulnerabilityID"]),"security",severity.get(v.get("Severity"),"medium"),"finding",
                  "Vulnerable dependency: "+_label(v.get("PkgName","unknown")),"Review advisory; upgrade to a supported fixed version and retest.",path,0,name))
            for v in target.get("Misconfigurations") or []:
                findings.append(F(_label(v["ID"]),"devops",severity.get(v.get("Severity"),"medium"),"finding","Infrastructure misconfiguration","Review scanner rule and correct infrastructure configuration.",path,0,name))
            for v in target.get("Secrets") or []:
                findings.append(F(_label(v["RuleID"]),"security","high","finding","Potential secret detected (value withheld)","Rotate verified secrets.",path,_line(v.get("StartLine")),name))
    return findings

def scan_all(inv: Inventory, names=NAMES, timeout=120):
    results={}; findings=[]
    with tempfile.TemporaryDirectory(prefix="vibeguard-scan-") as temp:
        base=Path(temp); snapshot=base/"source"; snapshot.mkdir()
        for rel,body in inv.files.items():
            p=snapshot/rel; p.parent.mkdir(parents=True,exist_ok=True); p.write_text(body,encoding="utf-8")
        # Deliberately prevent repo-specific scanner settings and app execution.
        for name in names:
            if name not in NAMES: raise ValueError("Unknown scanner")
            if not inv.files:
                results[name]={"status":"failed","reason":"Empty source snapshot"}; continue
            exe=shutil.which(name)
            if not exe:
                results[name]={"status":"unavailable","reason":"Executable not installed"}; continue
            exe=str(Path(exe).resolve())
            env={k:v for k,v in os.environ.items() if k in {"PATH","HOME","USERPROFILE","SYSTEMROOT","TMP","TEMP","SSL_CERT_FILE","XDG_CACHE_HOME","TRIVY_CACHE_DIR"}}
            env.update({"SEMGREP_SEND_METRICS":"off","SEMGREP_ENABLE_VERSION_CHECK":"0","GITLEAKS_CONFIG":"","NO_COLOR":"1"})
            target=str(snapshot); report=base/"gitleaks.json"
            if name=="semgrep":
                args=[exe,"scan","--config",str(Path(__file__).with_name("semgrep.yml")),"--metrics","off","--disable-version-check","--no-git-ignore","--json",target]
            elif name=="gitleaks":
                args=[exe,"dir","--config="+str(Path(__file__).with_name("gitleaks.toml")),"--redact=100","--report-format=json","--report-path="+str(report),"--no-banner",target]
            else:
                args=[exe,"fs","--scanners","vuln,misconfig,secret","--skip-db-update","--skip-java-db-update","--skip-check-update","--offline-scan","--format","json","--exit-code","0",target]
            code,raw,error=_run(args,base,timeout,env)
            if error or code not in ({0,1} if name=="gitleaks" else {0}):
                results[name]={"status":"failed","reason":error or f"Exit code {code}"}; continue
            try:
                if name=="gitleaks" and report.exists():
                    if report.stat().st_size>MAX_RESULT: raise ValueError("large result")
                    raw=report.read_bytes()
                parsed=json.loads(raw or b"")
                hits=decode(name,parsed,snapshot)
            except (OSError,ValueError,TypeError,KeyError,AttributeError):
                results[name]={"status":"failed","reason":"Invalid or incomplete scanner output"}; continue
            if name=="gitleaks" and code==1 and not hits:
                results[name]={"status":"failed","reason":"Exit indicated findings but report empty"}; continue
            findings.extend(hits)
            results[name]={"status":"completed","finding_count":len(hits),"scope":"bounded UTF-8 source snapshot; not repository history"}
    return results,findings
