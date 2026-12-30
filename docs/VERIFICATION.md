# Verification record

Python 3.12, installed FastMCP implementation from MCP 1.29.0.
Local execution: direct workflow (same stage functions used by the LangGraph
graph). No external services invoked. The sample is intentionally vulnerable.

- 18 unittest cases discovered; 17 passed, one skipped (LangGraph unavailable).
- Real MCP stdio client initialized server, listed tools and invoked scan_project.
- Built-in audit flagged unsafe shell execution and SQL interpolation; JSON report
  contains metadata rather than sensitive source lines.
- Adapter decoding tested using representative JSON fixture data; negative tests
  confirm missing scanner and invalid scanner output block.
- Proposal only, decline, approval, repeat rejection, symlinks and stale hash tested.
- Gate rejects missing controls, high findings, incomplete/missing evidence, partial
  audits and changed report digest; positive gate path uses synthetic completed
  scans and review attestations in a unit test, not a real production certification.
- CLI sample gate returned 2 (blocked); all three scanner binaries unavailable.
- JSON/YAML/TOML syntax parsing passed. This is not a semantic integration test.

Not verified: LangGraph package install (package repository unavailable in this
execution environment), actual Semgrep/Trivy/Gitleaks binary execution, container
build/run, real Ollama/OpenAI/Gemini inference, editor-specific client imports,
GitHub-hosted CI runs, k6 and OTel/Prometheus deployments. Scanner adapters are
implemented, but must be integration-tested against approved installed versions.
No claim of production certification is made.
