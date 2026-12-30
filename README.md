# VibeGuard AI
**Evidence-first production engineering MCP starter kit for AI-assisted developers.**

VibeGuard inspects a host-selected repository, runs deterministic engineering
checks and real scanner command adapters, reports evidence and unresolved
controls, and blocks the release gate until required checks are satisfied.
It does **not** deploy applications, execute arbitrary agent commands, or
certify security. Its static rules are heuristics, not a comprehensive SAST
engine. The intentionally vulnerable sample application is for scanning only.

## Quick start (Windows / macOS / Linux)

Install Python 3.11 or 3.12 and Git. Extract this ZIP, cd into the folder:

```bash
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell (instead):
# .\.venv\Scripts\Activate.ps1
python -m pip install .
vibeguard audit examples/sample-app --output sample-report.json
vibeguard gate sample-report.json --project examples/sample-app
```

The example should be blocked; CLI gate exit 2 means blocked, 0 means eligible
for final human review, 1 means failure. The audit itself writes a report and
exits 0 even if the report is blocked. Put reports outside the audited repository
to avoid including them in subsequent snapshots. Audit requires LangGraph by
default. For troubleshooting, the same deterministic stages can execute directly:
`vibeguard audit PROJECT --engine direct --no-external`.
Scans omitted or unavailable never count as passed.

### Install actual scanners
Install trusted release binaries of Semgrep, Gitleaks (v8, with `dir` command
and built-in default config support), and Trivy on PATH. For Semgrep:
`python -m pip install "semgrep>=1.100,<2"`. Use official release assets or your
approved package registry for Trivy and Gitleaks. Review scanner versions and
advisories before running. Populate Trivy's vulnerability databases on a
trusted machine with network access:

```bash
trivy image --download-db-only
trivy image --download-java-db-only
```

Trivy runs offline with DB updates disabled; periodically refresh the databases
and verify their freshness. Misconfiguration bundle availability varies by
Trivy version. Missing databases or malformed scanner output block the gate.
The adapters use actual subprocess calls, JSON decoding, deadlines, no shell,
and suppress raw diagnostic text to reduce secret exposure.
The included Semgrep rules are intentionally compact; expand with an approved,
versioned ruleset for your stack. Gitleaks scans working snapshot only, not Git
history. Trivy reviews supported manifests/configs, not deployed resources or
built container layers. Tool completion is not proof of detection completeness.

## Connect your coding assistant

Copy the example settings from `.cursor/mcp.json`, `.vscode/mcp.json`,
`.codex/config.toml`, or `config/claude_desktop_config.json` into the relevant
client's settings (merge, don't overwrite existing settings). Replace the
project path and if necessary the command with the absolute path to
`.venv/bin/vibeguard-mcp` or `.venv\Scripts\vibeguard-mcp.exe`.
Set VIBEGUARD_ENGINE=direct only if intentionally running without LangGraph.
These are stdio MCP examples; no public HTTP service is opened.
Client installs/configuration syntax can vary by version; verify in your editor.
For manual smoke testing use `python -m vibeguard.server` after setting
`VIBEGUARD_PROJECT_ROOT` to your application directory. It waits for MCP input.
For Codex use the provided TOML stanza in your trusted Codex config (or use
your client MCP settings). Project root is chosen by the host, never by tool
arguments. A separate server process is needed per project.

Suggested prompt:
> Use VibeGuard scan_project, analyze findings by severity, explain unverified
> controls, propose only supported hygiene changes, and give me a prioritized
> remediation/test plan. Do not mark deployment approved without evidence.

### MCP tool inventory

| Tool | Actual implementation |
|---|---|
| scan_project | Full five-category audit + optional scanners |
| audit_category | Focused deterministic audit |
| audit_security | Security checks plus all three scanner adapters |
| validate_production | Fresh full scan and fail-closed gate |
| propose_remediation | Persist constrained proposal, no repo writes |
| model_advice | Optional aggregate advisory reasoning |
| engineering_checklist | Control catalog |

Architecture, database, testing, DevOps, observability and quality checks are
grouped under audit_category. Runtime proof, application-specific fixes, test
generation, and production deployments remain the owner's responsibility.
See [control verification](docs/CONTROL-VERIFICATION.md).

## Local AI and optional cloud AI
Ollama is optional; install it locally, start its service, and pull a model:

```bash
ollama pull qwen2.5-coder:7b
vibeguard audit PROJECT --advice ollama
```

Set VIBEGUARD_OLLAMA_URL (default http://127.0.0.1:11434) and
VIBEGUARD_OLLAMA_MODEL if desired. Use a trusted local endpoint. Advice sends
only finding IDs/counts, scanner statuses and unresolved control IDs, not file
contents or source excerpts. Cloud advice is OFF by default. Opt in with
VIBEGUARD_ALLOW_CLOUD=1 and provide OPENAI_API_KEY / VIBEGUARD_OPENAI_MODEL
or GEMINI_API_KEY / VIBEGUARD_GEMINI_MODEL in the host environment.
Then use --advice openai or --advice gemini. Cloud providers receive aggregate
data and may log it; check your policy. Model output is advisory only and never
affects the gate. URLs, models and API availability are not verified here.

## Safe remediation
MCP can propose changes only to .gitignore and .dockerignore, using fixed
allowlisted additions. Existing content is preserved. The proposal records
the original file hash and required lines. It is written to private host state
(~/.vibeguard by default). No patch application or shell tool is exposed to MCP.

```bash
vibeguard propose PROJECT .gitignore
vibeguard apply PROJECT PROPOSAL_ID
```

Review displayed additions in a human-controlled interactive terminal and type
the exact APPLY phrase. Changes after the proposal invalidate it. Symlinks,
hardlinks and traversal are rejected. Approval is local OS trust, not a
cryptographic authorization service; do not give an untrusted agent access to
the same shell/OS account. Review Git diffs and rescan. Ignore rules don't remove
already-tracked secrets; rotate/revoke and handle history separately. All other
code fixes require a normal reviewed PR.

## Policy and manual review
A high/critical finding, incomplete inventory, unavailable/failed required
scanner, partial audit, or unreviewed control blocks status. Medium/low
findings require triage even if the gate is eligible. All observed/missing
control markers require human review. This conservative default avoids treating
grep results as validated controls.

```bash
vibeguard attest report.json CONTROL-health --evidence "Staging drain test ticket ENG-12; reviewer verified" --output attest.json
vibeguard gate report.json --attestations attest.json --project PROJECT
```

Repeat attest for each relevant control with actual verified evidence or
reviewed not-applicable rationale. Entries expire 24h from initial review and
bind to a digest of the audit evidence; a changed snapshot invalidates it.
Use --project to compare current bounded source to audit. Critical/high findings
cannot be waived via attestations. Gate can be eligible only after the
evidence is reviewed; final release decision is human-owned.
Attestations/reports are local JSON; they are not signed. Protect their
integrity via OS permissions, a trusted build pipeline and protected review.
Never accept report/attestation files from untrusted PR authors.

## Container setup
Build using Docker (network access required for dependencies/image pulls).
Review the base/scanner image tags and pin verified digests before production.

```bash
export VIBEGUARD_PROJECT_ROOT=/absolute/path/to/project
docker compose build
docker compose run --rm --entrypoint trivy vibeguard image --download-db-only
docker compose run --rm --entrypoint trivy vibeguard image --download-java-db-only
docker compose run --rm --entrypoint vibeguard vibeguard audit /project
```

For Docker stdio MCP, configure the client to launch
`docker compose -f /absolute/path/to/compose.yaml run --rm -T vibeguard`
with the host root env set. Ensure host project files are readable by
UID 10001, state/cache volumes are writable by that UID; do not mount the
Docker socket. Container proposal state is isolated; use native CLI approval
workflow for applying edits to the host (container project mount is read-only).
Docker/Compose build and image binary paths have not been verified in this
environment. Restrict outbound access in your environment if needed. Ollama in
Docker uses host.docker.internal; host Ollama must be reachable through a trusted
interface. Do not expose it publicly.

## Testing and observability
* `python -m unittest discover -s tests -v`: VibeGuard unit + real MCP stdio tests.
* `vibeguard test PROJECT --image trusted-test-image:local --preset python`:
  executes the project's pytest in an existing trusted Docker image with no
  network, nonroot user, limited resources, read-only project, no host secrets
  and an interactive confirmation. Use a prebuilt test image with dependencies
  and pytest already installed. For Node use --preset node and a compatible
  npm test script. This is not a hardened malware sandbox; run untrusted projects
  in a dedicated VM and exclude secrets from the project mount.
* `python ops/health_probe.py http://127.0.0.1:8000/health`: local health probe.
* `k6 run -e TARGET_URL=http://127.0.0.1:8000/health ops/load-smoke.js`:
  optional bounded local smoke load test (k6 separately installed). Adjust
  thresholds to your actual service SLO on authorized staging.
* `ops/otel-collector.yaml`, `ops/prometheus.yml`, `ops/alerts.yml`:
  starter local OpenTelemetry collector, Prometheus scrape and alert.
  Instrument your application using its language SDK; configure production backends
  and durable alerts separately. Do not send credentials or PII in telemetry.
* `.github/workflows/ci.yml`: tests this package on push/PR and validates the
  unsafe sample is blocked. `config/release-gate.yml.example` shows a
  protected staging/production gate integration; provision trusted tool
  installation and report-bound attestation delivery before enabling.

## Security boundary and limitations
The project inventory scans bounded UTF-8 text, up to 4,000 entries, 512 KB per
file, 12 MB total; ignores common dependency/build dirs and symlinks. Oversized
or unreadable selected files block release. Binary, unsupported extensions,
repository history, runtime infrastructure, deployment settings and generated
artifacts are outside scope. Scan results are indicators, not proof. A live app
may have vulnerabilities not represented by static files. Do not rely on this
as your only security test. The scanner CLIs are trusted dependencies; they may
have vulnerabilities themselves; run in an isolated environment for hostile
repositories, avoid concurrent filesystem mutations and protect PATH/state.
Subprocess scanner output is parsed, not executed; raw evidence strings and
credential values are withheld but file names and rule identifiers can still be
sensitive/untrusted. Avoid logging private report data publicly.

This release includes a working direct audit engine, real FastMCP transport,
scanner invocations/adapters, local proposal/apply flow, tests, client configs
and operational examples. LangGraph, Docker, external scanners, real model
endpoints, k6 and collector stack must be installed and exercised on your
host before considering the plugin ready for production use. No enterprise
multi-tenant auth, distributed scanner workers, authenticated HTTP server,
general-purpose automated fixes, full dependency history scan, signed
attestations or automated cloud deployment are implemented.
