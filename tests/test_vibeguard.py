import json, os, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from datetime import datetime,timedelta,timezone
from vibeguard.core import Inventory, safe_path, digest
from vibeguard.checks import audit, CONTROLS
from vibeguard.scanners import decode, scan_all
from vibeguard.workflow import run
from vibeguard.policy import evaluate,report_id
from vibeguard.remediation import plan,apply
from vibeguard.testing import test_command
from vibeguard.models import advice

class Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)/"project"; self.root.mkdir()
        self.state=Path(self.temp.name)/"state"
        self.env=patch.dict(os.environ,{"VIBEGUARD_STATE_DIR":str(self.state)})
        self.env.start()
    def tearDown(self):
        self.env.stop(); self.temp.cleanup()
    def test_real_builtin_scan(self):
        (self.root/"app.py").write_text('import subprocess\nsubprocess.run("x", shell=True)\npassword="fictional-password123"\n')
        report=run(self.root,scanner_names=[],engine="direct")
        ids={x["id"] for x in report["findings"]}
        self.assertIn("SHELL_TRUE",ids); self.assertIn("SECRET_LITERAL",ids)
        self.assertNotIn("fictional-password123",json.dumps(report))
        self.assertEqual(set(report["categories"]),set(CONTROLS))
        self.assertEqual(report["gate"]["status"],"blocked")
    def test_control_marker_not_pass(self):
        (self.root/"a.py").write_text("import redis")
        report=run(self.root,scanner_names=[],engine="direct")
        self.assertIn("CONTROL-cache-cdn",report["gate"]["unreviewed_controls"])
    def test_symlink_and_path_traversal(self):
        outside=Path(self.temp.name)/"outside.py"; outside.write_text("eval('x')")
        (self.root/"link.py").symlink_to(outside)
        inv=Inventory.collect(self.root)
        self.assertNotIn("link.py",inv.files)
        for target in ["../outside.py","link.py",str(outside)]:
            with self.assertRaises(ValueError): safe_path(self.root,target)
    def test_scanner_unavailable_blocks(self):
        (self.root/"app.py").write_text("x=1")
        with patch("vibeguard.scanners.shutil.which",return_value=None):
            report=run(self.root,engine="direct")
        self.assertEqual(report["scanners"]["semgrep"]["status"],"unavailable")
        self.assertEqual(report["gate"]["status"],"blocked")
    def test_adapters_decode(self):
        s=decode("semgrep",{"results":[{"check_id":"x","path":"a.py","start":{"line":3},"extra":{"severity":"ERROR","message":"private"}}]},self.root)
        self.assertEqual(s[0].severity,"high"); self.assertEqual(s[0].line,3)
        g=decode("gitleaks",[{"RuleID":"token","File":"a.py","Secret":"do-not-print","StartLine":2}],self.root)
        self.assertNotIn("do-not-print",json.dumps([x.json() for x in g]))
        t=decode("trivy",{"SchemaVersion":2,"Results":[{"Target":"requirements.txt","Vulnerabilities":[{"VulnerabilityID":"CVE-test","Severity":"CRITICAL","PkgName":"demo"}]}]},self.root)
        self.assertEqual(t[0].severity,"critical")
    def test_scanner_failure(self):
        (self.root/"app.py").write_text("x=1")
        with patch("vibeguard.scanners.shutil.which",return_value="/bin/true"),patch("vibeguard.scanners._run",return_value=(0,b"not json",None)):
            result,_=scan_all(Inventory.collect(self.root),["semgrep"])
        self.assertEqual(result["semgrep"]["status"],"failed")
    def test_partial_audit_blocked(self):
        report=run(self.root,categories=["quality"],scanner_names=[],engine="direct")
        self.assertIn("Partial audit cannot authorize production",report["gate"]["blockers"])
    def test_attestation_bound_to_report(self):
        (self.root/"app.py").write_text("x=1")
        report=run(self.root,scanner_names=[],engine="direct")
        report["scanners"]={s:{"status":"completed"} for s in ("semgrep","trivy","gitleaks")}
        report["report_id"]=report_id(report)
        att={"report_id":report_id(report),"expires_at":(datetime.now(timezone.utc)+timedelta(hours=1)).isoformat(),"controls":{x["id"]:"review record" for x in report["findings"]}}
        self.assertEqual(evaluate(report,att)["status"],"eligible_for_human_release_review")
        report["inventory"]["snapshot_sha256"]="changed"
        self.assertEqual(evaluate(report,att)["status"],"blocked")
    def test_malformed_report_blocked(self):
        report={"schema_version":1,"categories":list(CONTROLS),"inventory":{"files":1},"findings":[],"scanners":{s:{"status":"completed"} for s in ("semgrep","gitleaks","trivy")}}
        report["report_id"]=report_id(report)
        self.assertEqual(evaluate(report)["status"],"blocked")
    def test_high_cannot_be_attested_away(self):
        (self.root/"a.py").write_text("eval('x')")
        report=run(self.root,scanner_names=[],engine="direct")
        self.assertTrue(any("EVAL" in b for b in report["gate"]["blockers"]))
    def test_proposal_no_mutation_and_decline(self):
        proposal=plan(self.root,".gitignore")
        self.assertFalse((self.root/".gitignore").exists())
        self.assertEqual(apply(self.root,proposal["id"],lambda _:False)["status"],"declined")
        self.assertFalse((self.root/".gitignore").exists())
    def test_proposal_approved_once(self):
        proposal=plan(self.root,".gitignore")
        self.assertEqual(apply(self.root,proposal["id"],lambda _:True)["status"],"applied")
        self.assertIn(".env",(self.root/".gitignore").read_text())
        with self.assertRaises(FileNotFoundError): apply(self.root,proposal["id"],lambda _:True)
        self.assertEqual(plan(self.root,".gitignore")["status"],"no_change")
    def test_stale_proposal(self):
        target=self.root/".dockerignore"; target.write_text("initial")
        proposal=plan(self.root,".dockerignore"); target.write_text("modified")
        with self.assertRaises(ValueError): apply(self.root,proposal["id"],lambda _:True)
        self.assertEqual(target.read_text(),"modified")
    def test_reject_symlink_remediation(self):
        target=Path(self.temp.name)/"secret"; target.write_text("keep")
        (self.root/".gitignore").symlink_to(target)
        with self.assertRaises(ValueError): plan(self.root,".gitignore")
        self.assertEqual(target.read_text(),"keep")
    def test_cloud_disabled(self):
        with patch.dict(os.environ,{"VIBEGUARD_ALLOW_CLOUD":"0"}):
            with self.assertRaises(ValueError): advice({"findings":[],"scanners":{},"gate":{"unreviewed_controls":[]}},"openai")
    def test_docker_command_is_constrained(self):
        with patch("vibeguard.testing.shutil.which",return_value="/usr/bin/docker"):
            cmd=test_command(self.root,"test-image:local","python")
        self.assertIn("--network",cmd); self.assertIn("none",cmd); self.assertIn("--read-only",cmd); self.assertIn("--pull",cmd); self.assertIn("never",cmd)
    def test_langgraph_parity(self):
        try: import langgraph
        except ImportError: self.skipTest("LangGraph unavailable in this environment")
        self.assertEqual(run(self.root,scanner_names=[],engine="langgraph")["report_id"],run(self.root,scanner_names=[],engine="direct")["report_id"])

if __name__=="__main__": unittest.main()
