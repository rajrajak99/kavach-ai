import os
import sys
import time
import json
import argparse
import subprocess
from pathlib import Path
from typing import List, Dict, Any, Optional, Set

if sys.platform == "win32":
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

try:
    import requests
except ImportError:
    requests = None

from core.diff_parser import DiffParser, ParsedFileDiff
from core.surgical_analyzer import SurgicalAnalyzer, PatchFinding
from core.self_healing import SelfHealingTestRunner
from core.license_manager import LicenseManager, PlanTier
from core.custom_rules import load_custom_policy

IGNORE_DIRS = {
    'node_modules', '.git', 'venv', 'env', '.env', '__pycache__',
    '.pytest_cache', 'dist', 'build', '.idea', '.vscode', 'samples',
    'tests', 'test', 'scratch', 'leads', 'docs', 'assets', 'benchmarks',
    'scripts', 'marketing', '.user_uploaded', 'brain', '.next', 'out', 'kavach-web',
    '.github'
}
SUPPORTED_EXTS = {'.py', '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.cpp', '.cc', '.cxx', '.h', '.hpp', '.c', '.go', '.tf', '.tfvars'}

BOT_SIGNATURE = "<!-- KAVACH_AI_PR_REVIEW_BOT -->"
LEGACY_SIGNATURE = "<!-- AUTOPATCH_AI_PR_REVIEW_BOT -->"

def is_ignored_path(filepath: str, extra_ignores: Optional[Set[str]] = None) -> bool:
    """Returns True if file belongs to tests, leads, docs, scripts, or non-production directories."""
    if not filepath:
        return True
    norm = filepath.replace('\\', '/').lower().strip()
    parts = [p for p in norm.split('/') if p]
    all_ignores = IGNORE_DIRS.union(set(p.lower() for p in (extra_ignores or set())))
    if any(p in all_ignores or p.endswith('_tests') or p.endswith('_test') or p.startswith('test_') for p in parts[:-1]):
        return True
    filename = parts[-1] if parts else ""
    if (filename in ("tests.py", "test.py", "conftest.py", "tests.js", "test.js", "mock.py", "mocks.py") 
            or filename.startswith(("demo_", "benchmark_", "test_", "mock_", "mocks_"))
            or filename.endswith(("_test.py", ".test.js", ".spec.js", ".test.ts", ".spec.ts", "_mock.py", "_mocks.py", ".mock.js", ".mock.ts"))):
        return True
    if any(p in all_ignores for p in parts):
        return True
    return False

def safe_str(text: str) -> str:
    return text.encode('ascii', errors='ignore').decode('ascii')

def get_git_diff() -> Optional[str]:
    """Attempt to extract git diff from git CLI if available."""
    try:
        # Check if in GitHub Action pull request context
        base_ref = os.getenv("GITHUB_BASE_REF")
        if base_ref:
            cmd = ["git", "diff", f"origin/{base_ref}...HEAD", "--"]
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=10, encoding="utf-8", errors="replace")
            if p.returncode == 0 and p.stdout.strip():
                return p.stdout

        # Fallback 1: git diff against HEAD~1
        cmd = ["git", "diff", "HEAD~1"]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=10, encoding="utf-8", errors="replace")
        if p.returncode == 0 and p.stdout.strip():
            return p.stdout

        # Fallback 2: git diff unstaged/staged
        cmd = ["git", "diff", "HEAD"]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=10, encoding="utf-8", errors="replace")
        if p.returncode == 0 and p.stdout.strip():
            return p.stdout
    except Exception:
        pass
    return None

def scan_repository_files(target_dir: Path, extra_ignores: Optional[Set[str]] = None) -> List[ParsedFileDiff]:
    """Fallback scanner for whole repo or specified directory."""
    parser = DiffParser()
    file_diffs = []
    all_ignores = IGNORE_DIRS.union(set(p.lower() for p in (extra_ignores or set())))
    
    if target_dir.is_file():
        candidates = [target_dir] if not is_ignored_path(str(target_dir), all_ignores) else []
    else:
        candidates = []
        for root, dirs, files in os.walk(target_dir):
            dirs[:] = [d for d in dirs if d.lower() not in all_ignores and not d.lower().endswith(('_tests', '_test'))]
            for f in files:
                p = Path(root) / f
                try:
                    rel_name = str(p.relative_to(target_dir))
                except Exception:
                    rel_name = str(p)
                if is_ignored_path(rel_name, all_ignores):
                    continue
                if p.suffix.lower() in SUPPORTED_EXTS and not DiffParser.is_noise_file(f):
                    candidates.append(p)

    for p in candidates:
        try:
            with open(p, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            rel_name = str(p.relative_to(target_dir)) if target_dir.is_dir() else p.name
            fd = parser.parse_raw_snippet(rel_name, content)
            file_diffs.append(fd)
        except Exception as e:
            print(f"[!] Warning reading {p}: {e}")
            
    return file_diffs

def build_github_markdown_report(
    analysis: Dict[str, Any],
    total_files: int,
    healing_summary: Optional[Dict[str, Any]] = None,
    elapsed_ms: Optional[float] = None
) -> str:
    findings = analysis['findings']
    metrics = analysis['metrics']
    crit = metrics['critical']
    sec = metrics['security']
    perf = metrics['performance']
    if analysis.get('status') == 'SYNTAX_ERROR':
        status_badge = "🔴 SYNTAX ERROR — MERGE BLOCKED"
    else:
        status_badge = "🔴 MERGE BLOCKED" if (crit + sec) > 0 else ("🟡 WARNINGS DETECTED" if perf > 0 else "🟢 CLEAN - READY TO MERGE")

    latency_str = f"`{elapsed_ms:.1f} ms`" if elapsed_ms is not None else "`local AST`"

    lines = []
    lines.append(f"{BOT_SIGNATURE}")
    lines.append("## 🛡️ Kavach AI — Pull Request Security & Quality Audit")
    lines.append("")
    lines.append(f"> **Verdict:** {status_badge} | **AST Scan Latency:** {latency_str} | **Files Analyzed:** `{total_files}`")
    lines.append("")

    if healing_summary:
        if healing_summary.get("success"):
            lines.append("> ⚡ **Self-Healing Verification:** `PASSED` — Test suite verified patch with zero regressions! ✅")
        else:
            lines.append(f"> ⚠️ **Self-Healing Verification:** `ATTENTION` — {healing_summary.get('message', 'Manual review advised.')}")
        lines.append("")

    lines.append("| Metric | Count | CI Gate Policy |")
    lines.append("| :--- | :--- | :--- |")
    lines.append(f"| **Critical Exploits & RCE** | `{crit}` | `BLOCKED` |")
    lines.append(f"| **Security Vulnerabilities** | `{sec}` | `HIGH PRIORITY` |")
    lines.append(f"| **Resource / Perf Leaks** | `{perf}` | `ADVISORY` |")
    lines.append(f"| **Total Violations** | `{len(findings)}` | - |")
    lines.append("")

    if not findings:
        if analysis.get('status') == 'SYNTAX_ERROR':
            syn = analysis.get('syntax_error') or {}
            err_line = syn.get('line', '?')
            err_col = syn.get('column', '?')
            err_msg = syn.get('msg', 'Invalid syntax')
            lines.append("### ❌ Syntax Error Detected — Unable to Parse AST")
            lines.append(f"Input code could not be parsed by AST engine due to syntax error at line {err_line}, col {err_col}: `{err_msg}`.")
            lines.append("Fix syntax errors before Kavach can perform deterministic security verification.")
        else:
            lines.append("### ✅ All Security Checks Passed")
            lines.append("No high-signal AST security vulnerabilities, hardcoded secrets, or resource leaks detected in this pull request.")
        lines.append("")
        lines.append("---")
        lines.append("*Protected by [Kavach AI](https://github.com/rajrajak99/kavach-ai) (Apache-2.0) • [Web Console](https://kavach-security.vercel.app)*")
        return "\n".join(lines)

    lines.append("### 🚨 Detected Vulnerabilities & 1-Click Fixes")
    lines.append("")
    lines.append("| Severity | CWE ID | Category | File Line |")
    lines.append("| :--- | :--- | :--- | :--- |")
    for f in findings:
        sev_icon = "🚨 CRITICAL" if f.severity == "CRITICAL" else ("🛡️ SECURITY" if f.severity == "SECURITY" else "⚡ PERF")
        lines.append(f"| {sev_icon} | `{f.cwe_id or 'N/A'}` | **{f.category}** | `L{f.line_number}` |")

    lines.append("")
    lines.append("### ⚡ Surgical 1-Click GitHub Suggestions")
    lines.append("")
    for i, f in enumerate(findings, 1):
        lines.append(f"<details open><summary><b>Issue #{i}: {f.category} (Line {f.line_number})</b></summary>")
        lines.append("")
        lines.append(f"- **Vulnerability:** `{f.cwe_id or 'SECURITY'}` — {f.category}")
        lines.append(f"- **Impact:** {f.explanation}")
        lines.append("")
        lines.append("```suggestion")
        lines.append(f"{f.fixed_code}")
        lines.append("```")
        lines.append("")
        lines.append("</details>")
        lines.append("")

    lines.append("---")
    lines.append("*Protected by [Kavach AI](https://github.com/rajrajak99/kavach-ai) (Apache-2.0) — Local AST Security & CI Patch Gate*")
    return "\n".join(lines)

def _github_headers(token: str) -> Dict[str, str]:
    return {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github.v3+json",
        "Content-Type": "application/json",
        "User-Agent": "Kavach-AI-CI-Bot"
    }

def post_inline_pr_review(
    repo_full_name: str,
    pr_number: int,
    head_sha: str,
    inline_items: List[Dict[str, Any]],
    token: str
) -> None:
    """Post inline PR review suggestions on diff lines so maintainers get clickable Commit Suggestion buttons."""
    import urllib.request

    if not head_sha or not inline_items:
        return

    headers = _github_headers(token)
    existing_keys: Set[str] = set()
    try:
        req = urllib.request.Request(
            f"https://api.github.com/repos/{repo_full_name}/pulls/{pr_number}/comments",
            headers=headers
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            for rc in json.loads(resp.read().decode("utf-8")):
                existing_keys.add(f"{rc.get('path')}:{rc.get('line') or rc.get('original_line')}")
    except Exception as e:
        print(f"[*] Note: Could not inspect existing PR review comments: {e}")

    comments_payload = []
    for item in inline_items[:15]:
        rel_path = item["path"].replace("\\", "/").lstrip("./")
        line_num = int(item["line"])
        if f"{rel_path}:{line_num}" in existing_keys:
            continue
        f: PatchFinding = item["finding"]
        if not (f.fixed_code and f.fixed_code.strip()) or line_num <= 0:
            continue
        indent_prefix = item.get("indent", "")
        raw_lines = f.fixed_code.splitlines()
        if indent_prefix:
            suggestion_body = "\n".join(
                (indent_prefix + ln.lstrip()) if ln.strip() else ""
                for ln in raw_lines
            )
        else:
            suggestion_body = "\n".join(raw_lines)
        body = (
            f"🛡️ **Kavach AI (`{f.cwe_id or 'SECURITY'}`):** {f.category}\n\n"
            f"{f.explanation}\n\n"
            f"```suggestion\n{suggestion_body}\n```"
        )
        comments_payload.append({
            "path": rel_path,
            "line": line_num,
            "side": "RIGHT",
            "body": body,
        })

    if not comments_payload:
        return

    review_url = f"https://api.github.com/repos/{repo_full_name}/pulls/{pr_number}/reviews"
    payload = json.dumps({
        "commit_id": head_sha,
        "event": "COMMENT",
        "body": f"{BOT_SIGNATURE}\n🛡️ Inline surgical remediation suggestions detected by **Kavach AI**:",
        "comments": comments_payload,
    }).encode("utf-8")

    try:
        req = urllib.request.Request(review_url, data=payload, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=15):
            print(f"[+] Posted {len(comments_payload)} inline PR suggestion(s) on PR #{pr_number}")
    except Exception as e:
        print(f"[!] Note: Could not post inline PR review (non-fatal): {e}")

def post_github_comment(repo_full_name: str, pr_number: int, comment_body: str, token: str):
    """Post or update Pull Request comment using GitHub REST API."""
    import urllib.request

    headers = _github_headers(token)

    # 1. Check existing comments to prevent duplicate spam
    list_url = f"https://api.github.com/repos/{repo_full_name}/issues/{pr_number}/comments"
    existing_comment_id = None

    try:
        req = urllib.request.Request(list_url, headers=headers)
        with urllib.request.urlopen(req, timeout=15) as resp:
            comments = json.loads(resp.read().decode('utf-8'))
            for c in comments:
                b = c.get('body', '')
                if BOT_SIGNATURE in b or LEGACY_SIGNATURE in b:
                    existing_comment_id = c.get('id')
                    break
    except Exception as e:
        print(f"[*] Note: Could not query existing comments: {e}")

    # 2. Update existing or Create new comment
    if existing_comment_id:
        update_url = f"https://api.github.com/repos/{repo_full_name}/issues/comments/{existing_comment_id}"
        payload = json.dumps({"body": comment_body}).encode('utf-8')
        try:
            req = urllib.request.Request(update_url, data=payload, headers=headers, method="PATCH")
            with urllib.request.urlopen(req, timeout=15) as resp:
                print(f"[+] Updated existing AutoPatch review comment (ID: {existing_comment_id})")
                return
        except Exception as e:
            print(f"[!] Error updating comment: {e}")

    # Create fresh comment
    create_url = f"https://api.github.com/repos/{repo_full_name}/issues/{pr_number}/comments"
    payload = json.dumps({"body": comment_body}).encode('utf-8')
    try:
        req = urllib.request.Request(create_url, data=payload, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=15) as resp:
            print(f"[+] Posted fresh AutoPatch review comment on PR #{pr_number}")
    except Exception as e:
        print(f"[!] Error posting PR comment: {e}")

if sys.platform == "win32":
    try:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8")
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

def main():
    parser = argparse.ArgumentParser(description="Kavach AI - Autonomous GitHub Action / CI Bot")
    parser.add_argument("--path", default=".", help="Path to inspect (defaults to current dir)")
    parser.add_argument("--fail-on", default="CRITICAL", type=str.upper, choices=["CRITICAL", "HIGH", "ALL", "NONE"], help="Fail severity threshold")
    parser.add_argument("--heal", action="store_true", help="Run self-healing regression test verification on patches")
    parser.add_argument("--test-cmd", default="pytest", help="Test command for self-healing verification (default: pytest)")
    parser.add_argument("--license-key", default=os.getenv("KAVACH_LICENSE_KEY"), help="Kavach AI License Key (Pro / Team)")
    parser.add_argument("--config", default=None, help="Path to .kavach.yml custom rules policy")
    parser.add_argument("--exclude", nargs="*", default=[], help="Additional directories or files to exclude from security gate")
    parser.add_argument("--dry-run", action="store_true", help="Run without posting to GitHub API")
    args = parser.parse_args()

    print("=======================================================")
    print("  Kavach AI - Autonomous CI/CD PR Security Gate")
    print("=======================================================")

    # Enforce Zero-Loss License Policy (Free for Public / Pro for Personal / Team for Orgs)
    is_auth, active_tier, auth_msg = LicenseManager.validate_execution_policy(license_key=args.license_key)
    print(f"[+] License Policy: {active_tier.value} - {auth_msg}")
    if not is_auth:
        print(f"\n[!] ACCESS BLOCKED: {auth_msg}\n")
        sys.exit(1)

    policy = load_custom_policy(args.config, start_path=Path(args.path))
    if policy.source_path:
        print(f"[+] Custom Policy Loaded: {policy.source_path} ({len(policy.rules)} rule(s))")

    analyzer = SurgicalAnalyzer(policy=policy)
    diff_parser = DiffParser()

    # Step 1: Obtain diff or scan repository
    git_diff_raw = get_git_diff()
    file_diffs = []
    extra_excludes = set(args.exclude) if args.exclude else set()
    if policy.exclude_paths:
        extra_excludes.update(policy.exclude_paths)

    if git_diff_raw and git_diff_raw.strip():
        print("[+] Detected Git changeset via Git CLI. Parsing diff hunks...")
        raw_diffs = diff_parser.parse_git_diff(git_diff_raw)
        file_diffs = [
            fd for fd in raw_diffs
            if not is_ignored_path(fd.filename_new or fd.filename_old, extra_excludes)
            and not DiffParser.is_noise_file(fd.filename_new or fd.filename_old)
            and Path(fd.filename_new or fd.filename_old).suffix.lower() in SUPPORTED_EXTS
        ]
        ignored_count = len(raw_diffs) - len(file_diffs)
        if ignored_count > 0:
            print(f"[i] Filtered out {ignored_count} non-production/test/script/lead file(s) from security gate.")

        # If the changeset only modified ignored/test/doc files, pass immediately unless a CI workflow was changed
        if raw_diffs and not file_diffs:
            workflow_touched = any(
                ".github/workflows/" in (fd.filename_new or fd.filename_old or "").replace("\\", "/")
                for fd in raw_diffs
            )
            if workflow_touched:
                print("[+] Workflow setup change detected. Running baseline repository security scan...")
            else:
                print("[+] Pull Request only modifies non-production, test, or documentation files.")
                print("[+] Zero production changes detected. Security gate PASSED.")
                sys.exit(0)

        total_files = len(file_diffs)

    if not file_diffs:
        target_path = Path(args.path)
        print(f"[+] Scanning repository directory: {target_path.resolve()}")
        file_diffs = scan_repository_files(target_path, extra_ignores=extra_excludes)
        total_files = len(file_diffs)

    # Step 2: Run surgical analysis (measure real latency and collect inline PR review targets)
    t_scan0 = time.perf_counter()
    analysis = analyzer.generate_pull_request_review(file_diffs)
    elapsed_ms = (time.perf_counter() - t_scan0) * 1000.0
    findings = analysis['findings']
    metrics = analysis['metrics']

    by_file: Dict[str, List[PatchFinding]] = {}
    inline_items: List[Dict[str, Any]] = []
    if findings:
        for fd in file_diffs:
            fname = fd.filename_new or fd.filename_old
            if not fname:
                continue
            f_list = analyzer.analyze_file_diff(fd)
            if not f_list:
                continue
            if Path(fname).exists():
                by_file[fname] = f_list
            added_lines: Dict[int, str] = {
                cl.line_number_new: cl.content
                for h in fd.hunks
                for cl in h.lines
                if cl.line_type == '+' and cl.line_number_new
            }
            for f_obj in f_list:
                if f_obj.line_number in added_lines:
                    raw_l = added_lines[f_obj.line_number]
                    indent_str = raw_l[:len(raw_l) - len(raw_l.lstrip())]
                    inline_items.append({
                        "path": fname,
                        "line": f_obj.line_number,
                        "indent": indent_str,
                        "finding": f_obj,
                    })

    print(f"\nInspected {total_files} file(s) in {elapsed_ms:.1f} ms.")
    print(f"Findings: {metrics['critical']} Critical, {metrics['security']} Security, {metrics['performance']} Performance.\n")

    # Step 2.5: Self-Healing Test Verification (if enabled and files exist on disk)
    healing_summary = None
    if args.heal and by_file:
        try:
            print(f"[+] Running Self-Healing regression verification via '{args.test_cmd}'...")
            healing_runner = SelfHealingTestRunner(default_test_cmd=args.test_cmd)
            passed_count = 0
            tested_count = 0

            for fpath, file_findings in by_file.items():
                tested_count += 1
                h_res = healing_runner.heal_file(fpath, file_findings, test_command=args.test_cmd)
                if h_res.status in ("VERIFIED_PASSED", "VERIFIED_SYNTAX"):
                    passed_count += 1
                    print(f"[+] Verified safe patch on {fpath}: {h_res.message}")
                else:
                    print(f"[!] Self-healing notice on {fpath}: {h_res.message}")

            if tested_count > 0:
                all_safe = (passed_count == tested_count)
                healing_summary = {
                    "success": all_safe,
                    "message": f"{passed_count}/{tested_count} file patch(es) passed automated test verification."
                }
        except Exception as e:
            print(f"[*] Note: Self-healing test runner encountered notice: {e}")

    # Step 3: Generate Markdown report
    report_md = build_github_markdown_report(
        analysis,
        total_files,
        healing_summary=healing_summary,
        elapsed_ms=elapsed_ms
    )

    # Step 4: Write to GITHUB_STEP_SUMMARY if available
    step_summary_path = os.getenv("GITHUB_STEP_SUMMARY")
    if step_summary_path:
        try:
            with open(step_summary_path, "a", encoding="utf-8") as f:
                f.write(report_md + "\n\n")
            print("[+] Successfully wrote report to GitHub Step Summary.")
        except Exception as e:
            print(f"[!] Could not write to GITHUB_STEP_SUMMARY: {e}")

    # Step 5: Post PR summary + inline review suggestions if running inside GitHub Actions PR
    event_path = os.getenv("GITHUB_EVENT_PATH")
    gh_token = os.getenv("GITHUB_TOKEN") or os.getenv("INPUT_GITHUB_TOKEN")
    repo_name = os.getenv("GITHUB_REPOSITORY")

    if event_path and gh_token and repo_name and not args.dry_run:
        try:
            with open(event_path, "r", encoding="utf-8") as f:
                event_data = json.load(f)
            pr_data = event_data.get("pull_request")
            if pr_data:
                pr_number = pr_data.get("number")
                head_sha = (pr_data.get("head") or {}).get("sha", "")
                if pr_number:
                    print(f"[+] Detected Pull Request #{pr_number} on {repo_name}. Posting review comment...")
                    post_github_comment(repo_name, pr_number, report_md, gh_token)
                    if inline_items and head_sha:
                        post_inline_pr_review(repo_name, pr_number, head_sha, inline_items, gh_token)
        except Exception as e:
            print(f"[!] Failed to process GitHub event payload: {e}")

    # Step 6: Determine exit code
    crit = metrics['critical']
    sec = metrics['security']
    perf = metrics['performance']

    should_fail = False
    if analysis.get('status') == 'SYNTAX_ERROR':
        should_fail = True
    elif args.fail_on == "CRITICAL" and crit > 0:
        should_fail = True
    elif args.fail_on == "HIGH" and (crit > 0 or sec > 0):
        should_fail = True
    elif args.fail_on == "ALL" and (crit > 0 or sec > 0 or perf > 0):
        should_fail = True

    print("=======================================================")
    if should_fail:
        print(f"STATUS: FAILED (Blocking issues detected under policy: {args.fail_on})")
        print("=======================================================\n")
        sys.exit(1)
    else:
        print("STATUS: PASSED (Clean changeset)")
        print("=======================================================\n")
        sys.exit(0)

if __name__ == "__main__":
    main()
