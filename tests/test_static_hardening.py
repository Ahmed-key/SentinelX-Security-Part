"""Static checks over the package and the tracked text files (threat model T5, T7, T13)."""
import ast
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PKG = ROOT / "sentinelx_grc"
FORBIDDEN_IMPORTS = {"pickle", "cPickle", "joblib", "marshal", "shelve", "dill", "cloudpickle"}
FORBIDDEN_CALLS = {"eval", "exec", "compile", "__import__"}


def _py_files():
    return sorted(PKG.glob("*.py"))


@pytest.mark.parametrize("path", _py_files(), ids=lambda p: p.name)
def test_no_unsafe_deserialisation_or_dynamic_code(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            assert not {a.name.split(".")[0] for a in node.names} & FORBIDDEN_IMPORTS, f"{path.name}:{node.lineno}"
        if isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] not in FORBIDDEN_IMPORTS, f"{path.name}:{node.lineno}"
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):                 # bare builtins only: re.compile is fine
                assert node.func.id not in FORBIDDEN_CALLS, f"{path.name}:{node.lineno} calls {node.func.id}"
            name = getattr(node.func, "attr", "")
            if name == "load" and isinstance(node.func, ast.Attribute) and getattr(node.func.value, "id", "") == "yaml":
                raise AssertionError(f"{path.name}:{node.lineno} uses yaml.load; use safe_load")


def test_package_never_uses_unsafe_html():
    for path in _py_files():
        assert "unsafe_allow_html" not in path.read_text(encoding="utf-8"), path.name


SECRET_PATTERNS = {
    "private key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    "aws key id": re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    "github token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "slack token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    "generic secret assignment": re.compile(r"(?i)\b(?:api[_-]?key|secret|password|token)\b\s*[:=]\s*['\"][A-Za-z0-9/+_-]{16,}['\"]"),
}


def _tracked_text_files():
    try:
        out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
        files = [ROOT / line for line in out.splitlines()]
    except (OSError, subprocess.CalledProcessError):
        files = [p for p in ROOT.rglob("*") if p.is_file() and ".venv" not in p.parts and ".git" not in p.parts]
    return [p for p in files if p.suffix in {".py", ".md", ".json", ".yaml", ".yml", ".toml", ".txt", ".ps1", ".cfg"}
            and p.is_file() and p.name != "test_static_hardening.py"]


def test_no_secrets_in_tracked_text_files():
    hits = []
    for path in _tracked_text_files():
        text = path.read_text(encoding="utf-8", errors="ignore")
        for label, pattern in SECRET_PATTERNS.items():
            if pattern.search(text):
                hits.append(f"{path.relative_to(ROOT)}: {label}")
    assert not hits, hits


def test_env_files_are_git_ignored():
    assert re.search(r"(?m)^\.env\s*$", (ROOT / ".gitignore").read_text(encoding="utf-8"))