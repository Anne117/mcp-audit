"""Tests for the MCP audit CLI."""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/mcp_audit.py"


def run(*args, check=True):
    return subprocess.run([sys.executable, str(SCRIPT), *map(str, args)],
                          capture_output=True, text=True, check=check)


def test_clean_config_has_no_findings(tmp_path):
    md = tmp_path / "r.md"
    res = run("scan", ROOT / "examples/clean", "--md", md)
    assert res.returncode == 0
    assert "Нарушений не найдено" in md.read_text(encoding="utf-8")


def test_risky_config_flags_patterns(tmp_path):
    md = tmp_path / "r.md"
    js = tmp_path / "r.json"
    res = run("scan", ROOT / "examples/risky", "--md", md, "--json", js, check=False)
    assert res.returncode == 1
    text = md.read_text(encoding="utf-8")
    for code in ("shell_exec", "secret_in_env", "plaintext_remote",
                 "description_injection", "tool_shadowing", "unpinned_package"):
        assert code in text
    doc = json.loads(js.read_text(encoding="utf-8"))
    assert doc["meta"]["findings"] == 6


def test_missing_path_is_error():
    res = run("scan", ROOT / "nope", check=False)
    assert res.returncode == 2


def test_gen_lean_counts(tmp_path):
    js = tmp_path / "r.json"
    run("scan", ROOT / "examples/risky", "--json", js, check=False)
    lean = tmp_path / "AuditData.lean"
    subprocess.run([sys.executable, str(ROOT / "scripts/gen_lean.py"), str(js), "-o", str(lean)],
                   check=True)
    text = lean.read_text(encoding="utf-8")
    assert "import AuditInvariants" in text
    assert "risky: 5" in text
    assert "example : check model = true := by decide" in text
