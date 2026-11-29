from core.diff_parser import DiffParser
from core.surgical_analyzer import SurgicalAnalyzer


def _scan_python(code: str, filename: str = "app.py"):
    parser = DiffParser()
    analyzer = SurgicalAnalyzer()
    diff = parser.parse_raw_snippet(filename, code)
    return analyzer.generate_pull_request_review([diff]).get("findings", [])


def test_pathlib_slash_and_comments_not_flagged_as_zerodivision():
    code = """
from pathlib import Path
import os

def build_paths(workspace, sub, dead, _local, tmp_path):
    (workspace / sub).mkdir(exist_ok=True)
    wrapper = tmp_path / 'chromium-browser'  # Ubuntu's /usr/bin/chromium-browser
    (dead / f"{sub}.json").write_text("ok")
    os.utime(dead / _local.OWNER, (1, 1))
"""
    findings = _scan_python(code)
    assert [f for f in findings if f.cwe_id == "CWE-369"] == []


def test_max_lower_bound_and_prior_zero_guard_not_flagged():
    code = """
def score(overlap, query_terms):
    return overlap / max(len(query_terms), 1)

def divide(a: float, b: float) -> float:
    if b == 0:
        raise ValueError("zero")
    try:
        return a / b
    except Exception:
        return 0.0
"""
    findings = _scan_python(code)
    assert [f for f in findings if f.cwe_id == "CWE-369"] == []


def test_real_unguarded_division_still_flagged():
    code = """
def ratio(total, count_items):
    return total / count_items
"""
    findings = _scan_python(code)
    assert any(f.cwe_id == "CWE-369" for f in findings)


def test_parameterized_execute_with_bind_params_not_flagged():
    code = """
def get_doc(session, keyspace, table_name, name):
    query = f"SELECT * FROM {keyspace}.{table_name} WHERE name = %s"
    return session.execute(query, (name,))
"""
    findings = _scan_python(code)
    assert [f for f in findings if f.cwe_id == "CWE-89"] == []
