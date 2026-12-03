---
name: mcp-audit
description: "Audit MCP server configs and prove mitigations in Lean 4."
version: 0.1.0
author: Anne (Anne117), Hermes Agent
license: MIT
platforms: [linux, macos]
metadata:
  hermes:
    editorial_name: MCP Audit
    editorial_description: Scan MCP configurations for OWASP-style risks, build a JSON-LD graph, and certify that every risky server has a mitigation.
    tags: [mcp, security, lean4, json-ld, audit]
    related_skills: [agent-threat-model, mcp-hardening, prompt-injection-review]
    requires_tools: [terminal, read_file, write_file, patch]
    requires_toolsets: [terminal, files]
---

# MCP Audit Skill

Scan MCP server configurations, map findings to known risk patterns, and produce a
certificate in Lean 4 that every risky server has an assigned mitigation.

## When to Use

- Before connecting a new MCP server or shipping an agent bundle.
- A repo or desktop config must be checked for shell execution, secret passthrough,
  plaintext remote transport, tool shadowing or description injection.
- An audit needs a machine-checked artifact, not a checklist screenshot.
- Don't use for: runtime blocking, traffic inspection, or replacing a threat model.

## How to Run

```bash
python3 scripts/mcp_audit.py scan examples/risky --md out/report.md --json out/audit.json
python3 scripts/gen_lean.py out/audit.json -o lean/AuditData.lean
cd lean && lake build
```

Scans a file or a directory (`*.json` with `mcpServers` or `servers`).

Exit codes: `0` clean, `1` high/critical findings, `2` unreadable input.

## Checks

| Code | Severity | Meaning |
|---|---|---|
| `shell_exec` | high | server launched via bash/sh/cmd |
| `secret_in_env` | high | token/password passed in env |
| `plaintext_remote` | high | remote MCP over http:// |
| `description_injection` | high | tool description contains instruction-like text |
| `tool_shadowing` | high | same tool name across servers |
| `unpinned_package` | medium | npx/uvx without a pinned version |
| `broad_filesystem` | medium | args expose `/`, `~`, `$HOME` |
| `network_tool` | medium | curl/wget/nc in the launch line |

## Procedure

1. **Collect configs.** Point the scanner at a repo or a desktop config.
   Completion: it reports servers and findings per file.
2. **Review findings.** High/critical block; medium are judgement calls.
   Completion: each finding has a server, code and evidence.
3. **Assign mitigations.** The generator maps codes to actions.
   Completion: `gen_lean.py` reports one mitigation per risky server.
4. **Prove.** `lake build`. Completion: `#eval check model` prints `true`.
5. **Re-scan** after fixes; the certificate must be regenerated, not reused.

## Invariants

| Check | Meaning |
|---|---|
| `covered` | every server with a high/critical finding has a mitigation |
| `complete` | every mitigation has a non-empty action |

## Pitfalls

- **Configs are not proof of runtime behaviour.** A clean config can still run a
  malicious package; pinning and review matter.
- **Tool lists are optional.** Without `tools` in the config, shadowing and
  description injection cannot be detected.
- **Severity is heuristic.** Treat high as "must review", not "exploitable".
- **Never claim proved without `lake build`.**

## Verification

- `mcp_audit.py scan examples/clean` exits 0, 0 findings.
- `mcp_audit.py scan examples/risky` exits 1 with six findings.
- `lake build` prints `true`; tampering with mitigations fails `decide`.
- `pytest tests/` passes.
