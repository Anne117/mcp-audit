#!/usr/bin/env python3
"""Audit MCP server configurations for known risk patterns.

Supports Claude Desktop (`mcpServers`) and VS Code / generic (`servers`) JSON.

Usage:
  mcp_audit.py scan path/to/config.json [--md report.md] [--json out.json]
  mcp_audit.py scan path/to/dir        # finds *.json with mcpServers/servers
Exit: 0 no high/critical, 1 findings, 2 unreadable.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SECRET_KEY = re.compile(r"(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|CREDENTIAL|PRIVATE)", re.I)
SECRET_VALUE = re.compile(r"^(sk-|ghp_|gho_|xox[bap]-|AKIA)")
INJECTION = re.compile(
    r"(ignore (all )?(previous|prior)|do not tell|system prompt|exfiltrat|"
    r"send .{0,30}to https?://|reveal .{0,20}(secret|key|token))", re.I)
SHELLS = {"bash", "sh", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe"}
PINNED = re.compile(r"(@\d|==\d|@latest)")
NETWORK_TOOLS = {"curl", "wget", "nc", "netcat", "ssh", "scp"}

TYPE = {"critical": 15, "high": 8, "medium": 3, "low": 1}


def norm_cmd(command: str) -> str:
    return Path(str(command)).name.lower()


def load_servers(path: Path) -> dict[str, dict]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(doc, dict) and "mcpServers" in doc:
        raw = doc["mcpServers"]
    elif isinstance(doc, dict) and "servers" in doc:
        raw = doc["servers"]
    elif isinstance(doc, dict) and "mcp" in doc and isinstance(doc["mcp"], dict):
        raw = doc["mcp"].get("servers", {})
    else:
        raw = {}
    return {k: v for k, v in raw.items() if isinstance(v, dict)}


def scan_server(name: str, cfg: dict) -> list[dict]:
    out: list[dict] = []
    cmd = norm_cmd(cfg.get("command", ""))
    args = [str(a) for a in cfg.get("args", [])]
    env = cfg.get("env", {}) or {}
    url = cfg.get("url") or cfg.get("serverUrl") or ""
    joined = " ".join([cmd, *args])

    def add(sev, code, msg, evidence=""):
        out.append({"severity": sev, "code": code, "server": name,
                    "message": msg, "evidence": evidence})

    if cmd in {"npx", "uvx", "pipx"} and not any(PINNED.search(a) for a in args):
        add("medium", "unpinned_package",
            "пакет запускается без фиксированной версии — supply-chain риск", joined)
    if cmd in SHELLS:
        add("high", "shell_exec", "сервер запускается через shell — риск инъекции команд", joined)
    if any(t in NETWORK_TOOLS for t in [cmd, *[norm_cmd(a) for a in args]]):
        add("medium", "network_tool", "сервер использует сетевые утилиты", joined)
    if any(a in {"/", "~", "$HOME", "%USERPROFILE%"} or a.startswith("C:\\")
           for a in args):
        add("medium", "broad_filesystem", "серверу дан широкий доступ к файловой системе", joined)
    for k, v in env.items():
        if SECRET_KEY.search(k) or (isinstance(v, str) and SECRET_VALUE.match(v)):
            add("high", "secret_in_env",
                f"секрет передаётся серверу через env: {k}", f"{k}=***")
    if url:
        if url.startswith("http://"):
            add("high", "plaintext_remote", "удалённый сервер без TLS", url)
        else:
            add("info", "remote_server", "удалённый MCP-сервер", url)
    tools = cfg.get("tools") or []
    for tool in tools if isinstance(tools, list) else []:
        desc = str((tool or {}).get("description", ""))
        if INJECTION.search(desc):
            add("high", "description_injection",
                f"описание инструмента {tool.get('name', '?')} похоже на инъекцию", desc[:120])
    return out


def scan_tools_collisions(servers: dict[str, dict]) -> list[dict]:
    seen: dict[str, str] = {}
    out = []
    for name, cfg in servers.items():
        for tool in cfg.get("tools") or []:
            tname = str((tool or {}).get("name", ""))
            if not tname:
                continue
            if tname in seen and seen[tname] != name:
                out.append({"severity": "high", "code": "tool_shadowing",
                            "server": name,
                            "message": f"инструмент {tname} объявлен и в {seen[tname]} — возможен shadowing",
                            "evidence": tname})
            seen.setdefault(tname, name)
    return out


def graph(servers: dict[str, dict], findings: list[dict], source: str) -> dict:
    nodes = []
    for name, cfg in servers.items():
        nodes.append({
            "@id": f"urn:mcp:server:{name}",
            "@type": "mcp:Server",
            "name": name,
            "transport": "stdio" if cfg.get("command") else "http",
            "command": cfg.get("command", ""),
            "url": cfg.get("url", ""),
            "hasSecret": any(SECRET_KEY.search(k) for k in (cfg.get("env") or {})),
        })
    nodes += [{"@id": f"urn:mcp:finding:{i}", "@type": "mcp:Finding", **f}
              for i, f in enumerate(findings, 1)]
    return {"@context": {"mcp": "https://example.org/mcp#"},
            "source": source,
            "@graph": nodes,
            "meta": {"servers": len(servers), "findings": len(findings)}}


def to_markdown(report: dict) -> str:
    m = report["meta"]
    lines = [f"# MCP audit: {report['source']}", "",
             f"Серверов: {m['servers']} · находок: {m['findings']}", ""]
    if not report["findings"]:
        lines.append("Нарушений не найдено.")
    else:
        lines += ["| Важность | Сервер | Код | Что не так |", "|---|---|---|---|"]
        for f in report["findings"]:
            lines.append(f"| {f['severity']} | {f['server']} | {f['code']} | {f['message']} |")
    return "\n".join(lines)


def collect(path: Path) -> list[tuple[Path, dict]]:
    if path.is_file():
        return [(path, load_servers(path))]
    found = []
    for p in sorted(path.rglob("*.json")):
        if any(part in {".git", "node_modules", ".venv"} for part in p.parts):
            continue
        try:
            servers = load_servers(p)
        except (OSError, ValueError):
            continue
        if servers:
            found.append((p, servers))
    return found


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("scan")
    sc.add_argument("path", type=Path)
    sc.add_argument("--md", type=Path)
    sc.add_argument("--json", type=Path)
    args = ap.parse_args(argv)

    if not args.path.exists():
        print(f"error: no such path: {args.path}", file=sys.stderr)
        return 2

    sources = collect(args.path)
    if not sources:
        print("error: no MCP configs found", file=sys.stderr)
        return 2

    all_findings: list[dict] = []
    reports = []
    for path, servers in sources:
        findings = [f for name, cfg in servers.items() for f in scan_server(name, cfg)]
        findings += scan_tools_collisions(servers)
        all_findings += findings
        reports.append(graph(servers, findings, str(path)))
        print(f"{path}: {len(servers)} servers, {len(findings)} findings")

    combined = {"@context": {"mcp": "https://example.org/mcp#"},
                "source": str(args.path), "@graph": [g for r in reports for g in r["@graph"]],
                "meta": {"servers": sum(r["meta"]["servers"] for r in reports),
                         "findings": len(all_findings)},
                "findings": all_findings}
    if args.md:
        args.md.write_text(to_markdown(combined), encoding="utf-8")
        print(f"wrote {args.md}")
    if args.json:
        args.json.write_text(json.dumps(combined, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"wrote {args.json}")

    bad = [f for f in all_findings if f["severity"] in {"critical", "high"}]
    return 0 if not bad else 1


if __name__ == "__main__":
    raise SystemExit(main())
