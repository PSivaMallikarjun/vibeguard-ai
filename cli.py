from __future__ import annotations
import argparse,json,os,sys
from datetime import datetime,timedelta,timezone
from pathlib import Path
from .core import write_json, Inventory
from .workflow import run
from .policy import evaluate,report_id
from .remediation import plan,apply
from .models import advice
from .testing import run_tests

def interactive(phrase):
    if not sys.stdin.isatty(): raise ValueError("A human-controlled terminal is required")
    return input(f"Type {phrase} to continue: ")==phrase

def main():
    p=argparse.ArgumentParser(prog="vibeguard")
    sub=p.add_subparsers(dest="cmd",required=True)
    a=sub.add_parser("audit"); a.add_argument("project"); a.add_argument("--output",type=Path); a.add_argument("--engine",choices=["langgraph","direct"],default="langgraph"); a.add_argument("--no-external",action="store_true"); a.add_argument("--timeout",type=int,default=120); a.add_argument("--advice",choices=["ollama","openai","gemini"])
    g=sub.add_parser("gate"); g.add_argument("report",type=Path); g.add_argument("--attestations",type=Path); g.add_argument("--project",help="Recheck current source snapshot before release")
    t=sub.add_parser("attest"); t.add_argument("report",type=Path); t.add_argument("control"); t.add_argument("--evidence",required=True); t.add_argument("--output",required=True,type=Path)
    r=sub.add_parser("propose"); r.add_argument("project"); r.add_argument("target",choices=[".gitignore",".dockerignore"])
    r=sub.add_parser("apply"); r.add_argument("project"); r.add_argument("id")
    r=sub.add_parser("test"); r.add_argument("project"); r.add_argument("--image",required=True); r.add_argument("--preset",choices=["python","node"],required=True)
    args=p.parse_args()
    try:
        if args.cmd=="audit":
            result=run(args.project,scanner_names=[] if args.no_external else None,timeout=args.timeout,engine=args.engine)
            if args.advice:
                try: result["advice"]=advice(result,args.advice)
                except Exception as e: result["advice"]={"status":"failed","reason":type(e).__name__}
            if args.output: write_json(args.output,result)
        elif args.cmd=="gate":
            report=json.loads(args.report.read_text())
            attest=json.loads(args.attestations.read_text()) if args.attestations else None
            result=evaluate(report,attest)
            if args.project and Inventory.collect(args.project).fingerprint()!=report.get("inventory",{}).get("snapshot_sha256"):
                result["status"]="blocked"; result["blockers"].append("Project changed since audit")
            print(json.dumps(result,indent=2)); return 0 if result["status"]!="blocked" else 2
        elif args.cmd=="attest":
            report=json.loads(args.report.read_text()); rid=report_id(report)
            ids={f["id"] for f in report["findings"] if f["id"].startswith("CONTROL-")}
            if args.control not in ids or not args.evidence.strip(): raise ValueError("Invalid control or evidence")
            print(f"Review {args.control} for report {rid}. Evidence: {args.evidence}")
            if not interactive("ATTEST "+args.control): return 1
            data={"report_id":rid,"expires_at":(datetime.now(timezone.utc)+timedelta(hours=24)).isoformat(),"controls":{}}
            if args.output.exists():
                prev=json.loads(args.output.read_text())
                if prev.get("report_id")==rid and datetime.fromisoformat(prev["expires_at"])>datetime.now(timezone.utc):
                    data=prev
            data["controls"][args.control]=args.evidence
            write_json(args.output,data); result={"status":"recorded","expires_at":data["expires_at"]}
        elif args.cmd=="propose": result=plan(args.project,args.target)
        elif args.cmd=="apply":
            def confirm(proposal):
                print(json.dumps(proposal,indent=2))
                return interactive("APPLY "+args.id)
            result=apply(args.project,args.id,confirm)
        elif args.cmd=="test":
            print("Runs project-controlled code in a restricted Docker container. Use a trusted, locally prebuilt test image. No Docker socket or secrets are mounted.")
            if not interactive("RUN TESTS"): return 1
            return run_tests(args.project,args.image,args.preset)
        print(json.dumps(result,indent=2)); return 0
    except Exception as e:
        print(f"VibeGuard failed: {type(e).__name__}: {e}",file=sys.stderr); return 1

if __name__=="__main__": sys.exit(main())
