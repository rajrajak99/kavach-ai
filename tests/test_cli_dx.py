"""
Tests for v1.5.1 developer experience enhancements:
- `cli.py init` (.kavach.yml + optional GitHub Actions workflow scaffolding)
- `cli.py <files...> --no-patch` (multi-file pre-commit scanning)
- `cli.py <file> --apply` (syntax-verified in-place auto-fix + import injection)
- Lightweight `action.yml` & `.pre-commit-hooks.yaml` verification
"""

import ast
import json
import subprocess
import sys
from pathlib import Path

from cli import KAVACH_VERSION, init_workspace_config, scan_path
from core.custom_rules import load_custom_policy


REPO_ROOT = Path(__file__).resolve().parent.parent


def test_init_workspace_config_and_custom_policy(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    rc = init_workspace_config(str(tmp_path), with_workflow=True, force=False)
    assert rc == 0

    cfg_file = tmp_path / ".kavach.yml"
    wf_file = tmp_path / ".github" / "workflows" / "kavach.yml"
    assert cfg_file.is_file()
    assert wf_file.is_file()
    assert f"rajrajak99/kavach-ai@v{KAVACH_VERSION}" in wf_file.read_text(encoding="utf-8")

    # Loaded starter policy should detect pdb.set_trace()
    policy = load_custom_policy(str(cfg_file))
    assert len(policy.rules) == 1
    vuln_py = tmp_path / "debug_leftover.py"
    vuln_py.write_text("import pdb\npdb.set_trace()\n", encoding="utf-8")
    assert scan_path(str(vuln_py), config_path=str(cfg_file)) == 1

    # Should not overwrite customized .kavach.yml unless force=True
    cfg_file.write_text("# keep me\n", encoding="utf-8")
    init_workspace_config(str(tmp_path), with_workflow=False, force=False)
    assert cfg_file.read_text(encoding="utf-8") == "# keep me\n"


def test_cli_multi_file_no_patch_and_apply_in_place(tmp_path):
    token = "sk_" + "live_" + "99a8b7c6d5e4f3a2b10987654321"
    f1 = tmp_path / "clean_mod.py"
    f1.write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")

    f2 = tmp_path / "leaky_mod.py"
    f2.write_text(
        f'''import sqlite3

PAYMENTS_KEY = "{token}"

def lookup(conn, email: str):
    cur = conn.cursor()
    cur.execute(f"SELECT id FROM users WHERE email = '{{email}}'")
    return cur.fetchall()
''',
        encoding="utf-8",
    )

    # 1. Multi-file invocation (pre-commit style) with --no-patch leaves no .patch file
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "cli.py"), str(f1), str(f2), "--no-patch", "--json"],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    assert not (tmp_path / "autopatch.patch").exists()
    payload = json.loads(proc.stdout)
    assert payload["total_files"] == 2
    assert payload["total_findings"] == 2

    # 2. --apply fixes f2 in-place, injects `import os`, parses cleanly, and subsequent scan passes
    rc_apply = scan_path(str(f2), apply_fixes=True)
    assert rc_apply == 0

    fixed_src = f2.read_text(encoding="utf-8")
    ast.parse(fixed_src)
    assert "import os" in fixed_src
    assert 'os.environ.get("PAYMENTS_KEY", "")' in fixed_src
    assert 'cur.execute("SELECT id FROM users WHERE email = ?", (email,))' in fixed_src
    assert scan_path(str(f2)) == 0


def test_action_yml_and_precommit_hooks_integrity():
    action_text = (REPO_ROOT / "action.yml").read_text(encoding="utf-8")
    assert "requirements.txt" not in action_text
    assert "streamlit" not in action_text
    assert "requests>=2.28.0" in action_text
    assert "INPUT_CONFIG" in action_text
    assert "INPUT_SARIF_FILE" in action_text

    hook_text = (REPO_ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")
    assert "id: kavach-ai" in hook_text
    assert "--no-patch" in hook_text
