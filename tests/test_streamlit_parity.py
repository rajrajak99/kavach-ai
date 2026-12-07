"""
Verification tests for Streamlit parity with Vercel console + v1.5.1 engine:
- Polyglot snippet analysis (Python, TypeScript, Go, Terraform) & measured elapsed_ms
- In-memory .kavach.yml policy parsing (`load_custom_policy_from_text`)
- Unified `git apply` .patch generation & SARIF 2.1.0 export helpers from app.py
"""

import ast
import io
import json
import tarfile
from pathlib import Path

from core.custom_rules import load_custom_policy_from_text


REPO_ROOT = Path(__file__).resolve().parent.parent


def test_app_py_valid_python_syntax_and_polyglot_parity():
    app_src = (REPO_ROOT / "app.py").read_text(encoding="utf-8")
    ast.parse(app_src)
    for expected in (
        "AI_AGENT_SAMPLE",
        "GO_SAMPLE",
        "TS_SAMPLE",
        "TERRAFORM_SAMPLE",
        "build_snippet_unified_patch",
        "generate_sarif_report",
        "apply_all_patches_to_editor",
        "scan_public_github_repo",
        "render_github_repo_scanner",
        "BenchProctor v2026.12.01",
        "rajrajak99/kavach-ai@v1.6.0",
        "Install GitHub Action",
    ):
        assert expected in app_src


def test_inline_kavach_yml_and_patch_sarif_helpers():
    policy_yml = """
rules:
  - id: forbid-pdb
    pattern: '\\bpdb\\.set_trace\\s*\\('
    severity: CRITICAL
    cwe_id: CWE-489
    fix: "# Remove pdb breakpoint"
"""
    policy = load_custom_policy_from_text(policy_yml)
    assert len(policy.rules) == 1
    assert policy.rules[0].suggestion == "# Remove pdb breakpoint"

    import app as streamlit_app

    py_res = streamlit_app.analyze_code_cached(
        "import torch\nweights = torch.load(ckpt)\n",
        editor_lang="python",
    )
    assert isinstance(py_res.get("elapsed_ms"), float)
    assert any(f.cwe_id == "CWE-502" for f in py_res["findings"])

    go_res = streamlit_app.analyze_code_cached(
        streamlit_app.GO_SAMPLE,
        editor_lang="go",
    )
    assert any(f.cwe_id == "CWE-89" for f in go_res["findings"])

    ts_res = streamlit_app.analyze_code_cached(
        streamlit_app.TS_SAMPLE,
        editor_lang="typescript",
    )
    assert {"CWE-89", "CWE-79"}.issubset({f.cwe_id for f in ts_res["findings"]})

    tf_res = streamlit_app.analyze_code_cached(
        streamlit_app.TERRAFORM_SAMPLE,
        editor_lang="terraform",
    )
    assert len(tf_res["findings"]) >= 1

    patch_txt = streamlit_app.build_snippet_unified_patch(
        "import sqlite3\ncur.execute(f\"SELECT * FROM users WHERE id = '{uid}'\")\n",
        streamlit_app.analyze_code_cached(
            "import sqlite3\ncur.execute(f\"SELECT * FROM users WHERE id = '{uid}'\")\n",
            editor_lang="python",
        )["findings"],
        filename="handler.py",
        is_python=True,
    )
    assert "--- a/handler.py" in patch_txt
    assert "+++ b/handler.py" in patch_txt

    sarif = json.loads(streamlit_app.generate_sarif_report(go_res, filename="ledger_repo.go"))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["version"] == "1.6.0"
    assert len(sarif["runs"][0]["results"]) >= 1


def test_github_repo_url_parser_and_tarball_scanner():
    import app as streamlit_app

    assert streamlit_app.parse_github_repo_input("rajrajak99/kavach-ai") == ("rajrajak99", "kavach-ai", None)
    assert streamlit_app.parse_github_repo_input("https://github.com/tiangolo/fastapi/tree/master") == ("tiangolo", "fastapi", "master")
    assert streamlit_app.parse_github_repo_input("http://169.254.169.254/latest/meta-data") is None
    assert streamlit_app.parse_github_repo_input("not_a_repo") is None

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        files = {
            "demo-repo-main/src/api.py": b"import sqlite3\ndef q(c, uid):\n    c.execute(f\"SELECT * FROM users WHERE id = '{uid}'\")\n",
            "demo-repo-main/node_modules/pkg/index.js": b"eval(userInput);\n",
            "demo-repo-main/infra/main.tf": b'resource "aws_s3_bucket" "b" {\n  acl = "public-read"\n}\n',
        }
        for name, data in files.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))

    res = streamlit_app.scan_github_tarball_bytes(buf.getvalue(), "demo", "repo", resolved_branch="main", fetch_ms=10.0)
    assert res["status"] == "FAILED"
    assert res["repo"]["files_scanned"] == 2
    assert res["metrics"]["critical"] >= 1
    assert any(fp == "src/api.py" and f.cwe_id == "CWE-89" for fp, f in res["findings"])
    assert not any("node_modules" in fp for fp, _ in res["findings"])
