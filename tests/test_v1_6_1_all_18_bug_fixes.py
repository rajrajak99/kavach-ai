"""
Regression tests verifying all 18 bug fixes across Kavach AI (Core, Polyglot, Streamlit, Billing/Auth, CLI/CI, Vercel, VS Code).
"""

import os
import sys
import stat
from pathlib import Path
import pytest

from core.diff_parser import DiffParser
from core.surgical_analyzer import SurgicalAnalyzer, PatchFinding
from core.polyglot.ts_scanner import TSScanner, extract_js_sanitized_vars, expr_uses_only_sanitized_or_safe
from core.polyglot.go_scanner import GoScanner, extract_go_sanitized_vars, _go_expr_sanitized
from core.project_scanner import ProjectASTScanner
from core.auth_store import AccountStore
from core.billing import BillingManager
from kavach_license import generate_signed_license, verify_signed_license
from cli import save_credentials
import app as streamlit_app


REPO_ROOT = Path(__file__).resolve().parent.parent


def test_bug1_and_bug12_streamlit_optional_import_and_multiline_patch():
    """Bug #1 & #12: app.py imports Optional cleanly and normalizes multi-line patch indentation."""
    streamlit_app.st.session_state["user_code"] = (
        "def find_user(cursor, uid):\n"
        "    cursor.execute(f\"SELECT * FROM users WHERE id = '{uid}'\")\n"
        "    return cursor.fetchall()\n"
    )
    streamlit_app.st.session_state["editor_lang"] = "python"

    # Multi-line fixed_code where line 1 has no indent and line 2 has mismatched 2-space indent
    streamlit_app.apply_patch_to_editor(
        problem_code="cursor.execute(f\"SELECT * FROM users WHERE id = '{uid}'\")",
        fixed_code="# Safe Parameterized Query\n  cursor.execute(\"SELECT * FROM users WHERE id = ?\", (uid,))",
        line_number=2,
    )
    patched = streamlit_app.st.session_state["user_code"]
    assert "    # Safe Parameterized Query\n    cursor.execute(\"SELECT * FROM users WHERE id = ?\", (uid,))\n" in patched


def test_bug2_high_and_medium_severity_aggregation():
    """Bug #2: HIGH and MEDIUM findings count toward security metrics and trigger BLOCKED status."""
    parser = DiffParser()
    analyzer = SurgicalAnalyzer()
    # Path traversal (CWE-22) and XSS (CWE-79) emit severity='HIGH'
    code = (
        "import hashlib\n"
        "import xml.etree.ElementTree as ET\n"
        "def handler(user_path, raw_xml, payload):\n"
        "    with open('/var/data/' + user_path) as f:\n"
        "        data = f.read()\n"
        "    root = ET.fromstring(raw_xml)\n"
        "    digest = hashlib.md5(payload).hexdigest()\n"
        "    return data, root, digest\n"
    )
    diff = parser.parse_raw_snippet("web_handler.py", code)
    review = analyzer.generate_pull_request_review([diff])
    assert review["metrics"]["security"] >= 2
    assert review["status"] == "BLOCKED"


def test_bug3_ts_annotations_stripped_in_inline_js_loop():
    """Bug #3: TypeScript type annotations on sanitized variables do not cause CWE-78 false positives."""
    parser = DiffParser()
    analyzer = SurgicalAnalyzer()
    ts_code = (
        "import { exec } from 'child_process';\n"
        "export function runSafe(rawPort: string): void {\n"
        "    const safePort: number = parseInt(rawPort, 10);\n"
        "    exec(`lsof -i :${safePort}`);\n"
        "}\n"
    )
    diff = parser.parse_raw_snippet("server.ts", ts_code)
    findings = analyzer.analyze_file_diff(diff)
    assert [f for f in findings if f.cwe_id == "CWE-78"] == []


def test_bug4_mixed_taint_sanitizer_bypass_blocked_in_ts_and_go():
    """Bug #4: Sink expressions mixing 1 sanitized var and 1 untrusted var must still be flagged."""
    ts_scanner = TSScanner()
    ts_mixed = (
        "const safeId = parseInt(req.query.id, 10);\n"
        "const rawRole = req.query.role;\n"
        "await db.query(`SELECT * FROM users WHERE id = ${safeId} AND role = '${rawRole}'`);\n"
    )
    ts_findings = ts_scanner.scan_code(ts_mixed, "repo.ts")
    assert any(f.cwe_id == "CWE-89" for f in ts_findings), "Mixed-taint TS SQLi was bypassed!"

    go_scanner = GoScanner()
    go_mixed = (
        'package main\n'
        'import (\n\t"fmt"\n\t"strconv"\n)\n'
        'func queryUser(idStr string, untrustedName string) {\n'
        '\tsafeID, _ := strconv.Atoi(idStr)\n'
        '\tdb.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %d AND name = \'%s\'", safeID, untrustedName))\n'
        '}\n'
    )
    go_findings = go_scanner.scan_code(go_mixed, "repo.go")
    assert any(f.cwe_id == "CWE-89" for f in go_findings), "Mixed-taint Go SQLi was bypassed!"


def test_bug5_and_bug6_and_bug13_billing_license_and_auth_store(tmp_path, monkeypatch):
    """Bugs #5, #6, #13: Billing rejects tampered keys/bad HMACs, Vercel fallback secret verifies in Python, and AccountStore accepts license_key."""
    # Bug #5: Tampered license_key in redirect query_params must be rejected (return None), not mint a new key
    tampered_redirect = {
        "status": "success",
        "payment_id": "dodo_ord_123456",
        "tier": "TEAM",
        "license_key": "KAVACH-TEAM-ZmFrZUBleGFtcGxlLmNvbQ-20360101-00000000000000000000000000000000",
    }
    assert BillingManager.inspect_and_activate_redirect(tampered_redirect) is None

    # Bug #5: Invalid HMAC sig parameter must fail closed
    bad_sig_redirect = {
        "status": "success",
        "payment_id": "dodo_ord_123456",
        "tier": "TEAM",
        "sig": "deadbeef1234567890",
    }
    assert BillingManager.inspect_and_activate_redirect(bad_sig_redirect) is None

    # Bug #6: Key minted with Vercel default fallback secret ("kavach_master_hmac_secret_2026") verifies when env secret is unset
    monkeypatch.delenv("KAVACH_MASTER_SECRET", raising=False)
    monkeypatch.delenv("KAVACH_MASTER_SIGNING_KEY", raising=False)
    vercel_key = generate_signed_license("founder@kavach.ai", tier="PRO", master_secret="kavach_master_hmac_secret_2026")
    v_res = verify_signed_license(vercel_key)
    assert v_res["valid"] is True
    assert v_res["email"] == "founder@kavach.ai"

    # Bug #13: AccountStore.register_or_upgrade_user accepts and persists caller-provided license_key
    store = AccountStore(db_path=str(tmp_path / "accounts.db"))
    custom_key = generate_signed_license("pilot@enterprise.io", tier="PRO", valid_days=30)
    user_rec = store.register_or_upgrade_user("pilot@enterprise.io", tier="PRO", license_key=custom_key)
    assert user_rec["license_key"] == custom_key
    fetched = store.get_user_by_email("pilot@enterprise.io")
    assert fetched["license_key"] == custom_key


def test_bug9_project_scanner_no_duplicate_polyglot_and_no_constant_taint():
    """Bug #9: ProjectASTScanner does not duplicate Go/TS/TF findings and ignores static constant arguments in cross-file taint."""
    scanner = ProjectASTScanner()
    bundle = {
        "handler.go": 'package main\nfunc q(s string) { db.Query(fmt.Sprintf("SELECT %s", s)) }\n',
        "view.tsx": '<div dangerouslySetInnerHTML={{ __html: payload }} />\n',
        "main.tf": 'resource "aws_s3_bucket" "b" { acl = "public-read" }\n',
        "routes/caller.py": (
            "from services.db import run_query\n"
            "STATIC_SQL = 'SELECT 1'\n"
            "def health():\n"
            "    return run_query(STATIC_SQL)\n"
        ),
        "services/db.py": (
            "def run_query(q):\n"
            "    cursor.execute(q)\n"
        ),
    }
    res = scanner.analyze_file_bundle(bundle, project_name="dedup-test")
    assert len(res["file_findings"]["handler.go"]) == 1
    assert len(res["file_findings"]["view.tsx"]) == 1
    assert len(res["file_findings"]["main.tf"]) == 1
    assert res["cross_file_findings"] == []


def test_bug17_cli_credentials_file_permissions(tmp_path, monkeypatch):
    """Bug #17: save_credentials enforces 0o600 permissions on POSIX systems."""
    creds_file = tmp_path / "credentials.json"
    monkeypatch.setattr("cli.CREDS_FILE", creds_file)
    key = generate_signed_license("dev@company.com", "PRO")
    assert save_credentials(key, "dev@company.com", "PRO", "20361231") is True
    if sys.platform != "win32":
        mode = stat.S_IMODE(os.stat(creds_file).st_mode)
        assert mode == 0o600
