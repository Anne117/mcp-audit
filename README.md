# MCP Audit

[![ci](https://github.com/Anne117/mcp-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/Anne117/mcp-audit/actions/workflows/ci.yml)
[![lean](https://img.shields.io/badge/lean-4-blue)](https://lean-lang.org/)
[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Find risky MCP server configurations and certify that every risky server has a mitigation.

```
MCP configs  →  findings + JSON-LD graph  →  Lean 4 certificate
```

## Why

MCP went from a handful of CVEs to **701 in NVD by November 2026**; agent and MCP tooling
logged **2,675 CVEs in 2026** — roughly nine a day. Most incidents start with a boring
config: a shell wrapper, an unpinned `npx`, a token in `env`, a plaintext remote, two
servers exposing the same tool name.

This tool scans those configs, explains each finding, and produces a Lean certificate that
no risky server was left without a mitigation.

## Quickstart

```bash
git clone https://github.com/Anne117/mcp-audit
cd mcp-audit

python3 scripts/mcp_audit.py scan examples/risky --md out/report.md --json out/audit.json
python3 scripts/gen_lean.py out/audit.json -o lean/AuditData.lean

export PATH="$HOME/.elan/bin:$PATH"
cd lean && lake build
```

## Example output

```
examples/risky/claude_desktop_config.json: 5 servers, 6 findings
| high | shell | shell_exec    | server is launched through a shell |
| high | fetch | secret_in_env | secret passed to the server via env: GITHUB_TOKEN |
```

## Checks

| Code | Severity | What it catches |
|---|---|---|
| `shell_exec` | high | `bash -c`, `cmd`, `powershell` launchers |
| `secret_in_env` | high | `*_TOKEN`, `*_KEY`, `sk-`, `ghp_` in env |
| `plaintext_remote` | high | `http://` MCP endpoints |
| `description_injection` | high | "ignore previous", "send to http…" in tool text |
| `tool_shadowing` | high | duplicate tool names across servers |
| `unpinned_package` | medium | `npx`/`uvx` without a version |
| `broad_filesystem` | medium | `/`, `~`, `$HOME` in args |
| `network_tool` | medium | curl/wget/nc in the launch line |

## Tests

```bash
python -m pytest tests -q
```

Clean config → 0 findings; risky config → 6 findings and exit 1; the Lean generator counts
5 risky servers with mitigations.

## Limitations

- Static config analysis only; no runtime enforcement.
- Heuristic severities: high means "must review", not "exploitable".
- Tool-level checks need `tools` to be present in the config.
- The Lean certificate covers mitigation assignment, not the quality of each mitigation.

## Кратко по-русски

Сканирует конфиги MCP-серверов: запуск через shell, секреты в env, plaintext-remote,
инъекции в описаниях инструментов, shadowing имён, непроверенные версии пакетов. Строит
JSON-LD-граф и Lean-сертификат: у каждого рискованного сервера назначена мера.

## License

MIT © 2026 Anne (Anne117)
