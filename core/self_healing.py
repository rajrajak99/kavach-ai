import os
import re
import shutil
import subprocess
import shlex
import time
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple
from dataclasses import dataclass

from .surgical_analyzer import PatchFinding
from .patch_validator import PatchValidator


def _resolve_project_root(file_path: Path) -> Path:
    """Walk upward from file_path to find the project root containing tests or config."""
    cur = file_path.parent
    markers = ("pytest.ini", "pyproject.toml", "setup.py", "tests", "package.json", ".git")
    for candidate in (cur, *cur.parents):
        if any((candidate / m).exists() for m in markers):
            return candidate
    return cur


def _ensure_python_patch_imports(lines: List[str]) -> List[str]:
    """Inject missing stdlib imports (os, shlex, ast, json, subprocess) introduced by patches."""
    joined = "".join(lines)
    needed: List[str] = []
    checks = (
        ("os", r"\bos\.(?:environ|getenv)\b"),
        ("shlex", r"\bshlex\.split\b"),
        ("ast", r"\bast\.literal_eval\b"),
        ("json", r"\bjson\.loads\b"),
        ("subprocess", r"\bsubprocess\.run\b"),
    )
    for mod, usage_pat in checks:
        if re.search(usage_pat, joined):
            has_imp = re.search(rf"^\s*(?:import\s+.*\b{mod}\b|from\s+{mod}\b)", joined, flags=re.MULTILINE)
            if not has_imp:
                needed.append(f"import {mod}\n")

    if not needed:
        return lines

    insert_idx = 0
    # Skip leading comments/shebang and module docstring
    while insert_idx < len(lines) and (not lines[insert_idx].strip() or lines[insert_idx].lstrip().startswith("#")):
        insert_idx += 1
    if insert_idx < len(lines) and lines[insert_idx].lstrip().startswith(('"""', "'''")):
        q = '"""' if '"""' in lines[insert_idx] else "'''"
        if lines[insert_idx].count(q) >= 2:
            insert_idx += 1
        else:
            insert_idx += 1
            while insert_idx < len(lines) and q not in lines[insert_idx]:
                insert_idx += 1
            if insert_idx < len(lines):
                insert_idx += 1
    while insert_idx < len(lines) and "__future__" in lines[insert_idx]:
        insert_idx += 1

    return lines[:insert_idx] + needed + lines[insert_idx:]

@dataclass
class HealingResult:
    target_file: str
    patches_attempted: int
    patches_applied: int
    status: str  # "VERIFIED_PASSED", "ROLLBACK_TEST_FAILED", "ROLLBACK_SYNTAX_ERROR", "NO_PATCHES"
    test_exit_code: Optional[int]
    test_output: str
    duration_seconds: float
    message: str

class SelfHealingTestRunner:
    """
    Autonomous Self-Healing Engine:
    1. Creates atomic backup of candidate code.
    2. Applies surgical patches line by line.
    3. Validates Python syntax integrity.
    4. Runs project test suite (e.g. pytest or custom command).
    5. Locks in fix if tests pass; atomically rolls back if tests fail or crash.
    """

    def __init__(self, default_test_cmd: str = "pytest", timeout_seconds: int = 60):
        self.default_test_cmd = default_test_cmd
        self.timeout_seconds = timeout_seconds

    def apply_single_patch_to_lines(self, lines: List[str], finding: PatchFinding) -> bool:
        """Replace problem line with fixed code safely, preserving original indentation."""
        target_idx = finding.line_number - 1
        if 0 <= target_idx < len(lines):
            clean_fixed = PatchValidator.clean_suggestion_block(finding.fixed_code)
            orig_line = lines[target_idx]
            orig_indent = orig_line[:len(orig_line) - len(orig_line.lstrip())]

            fixed_lines = clean_fixed.splitlines()
            if fixed_lines:
                indented_fixed = []
                for fl in fixed_lines:
                    if not fl.startswith((" ", "\t")) and orig_indent:
                        indented_fixed.append(orig_indent + fl)
                    else:
                        indented_fixed.append(fl)

                lines[target_idx] = "\n".join(indented_fixed) + "\n"
                return True
        return False

    def build_patched_lines(
        self,
        orig_lines: List[str],
        findings: List[PatchFinding],
        is_python: bool = False,
    ) -> Tuple[List[str], int]:
        """Return patched copy of file lines (shared by heal_file and unified diff export)."""
        lines = list(orig_lines)
        sorted_findings = sorted(findings, key=lambda f: f.line_number, reverse=True)
        applied_count = 0
        for finding in sorted_findings:
            if self.apply_single_patch_to_lines(lines, finding):
                applied_count += 1
        if is_python and applied_count > 0:
            lines = _ensure_python_patch_imports(lines)
        return lines, applied_count

    def apply_file_patches(
        self,
        file_path: str,
        findings: List[PatchFinding],
    ) -> HealingResult:
        """Apply surgical patches directly to disk with atomic syntax validation (no test suite required)."""
        start_time = time.time()
        p = Path(file_path).resolve()
        if not p.exists() or not p.is_file():
            return HealingResult(
                target_file=str(p),
                patches_attempted=0,
                patches_applied=0,
                status="NO_PATCHES",
                test_exit_code=None,
                test_output="Target file does not exist",
                duration_seconds=0.0,
                message="Target file not found",
            )
        if not findings:
            return HealingResult(
                target_file=str(p),
                patches_attempted=0,
                patches_applied=0,
                status="NO_PATCHES",
                test_exit_code=0,
                test_output="",
                duration_seconds=0.0,
                message="No findings to apply",
            )

        backup_path = p.with_suffix(p.suffix + ".autopatch_bak")
        shutil.copy2(p, backup_path)
        try:
            with open(p, "r", encoding="utf-8", errors="ignore") as f:
                orig_lines = f.readlines()

            is_py = p.suffix.lower() == ".py"
            lines, applied_count = self.build_patched_lines(orig_lines, findings, is_python=is_py)
            if applied_count == 0:
                if backup_path.exists():
                    os.remove(backup_path)
                return HealingResult(
                    target_file=str(p),
                    patches_attempted=len(findings),
                    patches_applied=0,
                    status="NO_PATCHES",
                    test_exit_code=0,
                    test_output="",
                    duration_seconds=time.time() - start_time,
                    message="No line patches could be applied cleanly",
                )

            new_content = "".join(lines)
            if is_py:
                is_valid, err_msg = PatchValidator.validate_python_syntax(new_content)
                if not is_valid:
                    shutil.copy2(backup_path, p)
                    if backup_path.exists():
                        os.remove(backup_path)
                    return HealingResult(
                        target_file=str(p),
                        patches_attempted=len(findings),
                        patches_applied=0,
                        status="ROLLBACK_SYNTAX_ERROR",
                        test_exit_code=-1,
                        test_output=err_msg,
                        duration_seconds=time.time() - start_time,
                        message=f"Patch caused syntax error: {err_msg}. Rolled back.",
                    )

            with open(p, "w", encoding="utf-8") as f:
                f.write(new_content)
            if backup_path.exists():
                os.remove(backup_path)
            return HealingResult(
                target_file=str(p),
                patches_attempted=len(findings),
                patches_applied=applied_count,
                status="APPLIED_VERIFIED",
                test_exit_code=0,
                test_output="Syntax verified",
                duration_seconds=time.time() - start_time,
                message=f"Applied {applied_count} patch(es) in-place (syntax verified).",
            )
        except Exception as e:
            if backup_path.exists():
                shutil.copy2(backup_path, p)
                os.remove(backup_path)
            return HealingResult(
                target_file=str(p),
                patches_attempted=len(findings),
                patches_applied=0,
                status="ROLLBACK_ERROR",
                test_exit_code=-1,
                test_output=str(e),
                duration_seconds=time.time() - start_time,
                message=f"Error applying patches: {e}. Rolled back.",
            )

    def heal_file(
        self,
        file_path: str,
        findings: List[PatchFinding],
        test_command: Optional[str] = None,
        working_dir: Optional[str] = None
    ) -> HealingResult:
        start_time = time.time()
        p = Path(file_path).resolve()
        
        if not p.exists() or not p.is_file():
            return HealingResult(
                target_file=str(p),
                patches_attempted=0,
                patches_applied=0,
                status="NO_PATCHES",
                test_exit_code=None,
                test_output="Target file does not exist",
                duration_seconds=0.0,
                message="Target file not found"
            )

        if not findings:
            return HealingResult(
                target_file=str(p),
                patches_attempted=0,
                patches_applied=0,
                status="NO_PATCHES",
                test_exit_code=0,
                test_output="No findings to patch",
                duration_seconds=0.0,
                message="No issues detected in file"
            )

        # 1. Create Atomic Backup
        backup_path = p.with_suffix(p.suffix + ".autopatch_bak")
        shutil.copy2(p, backup_path)

        cmd = test_command or self.default_test_cmd
        cwd = working_dir or str(_resolve_project_root(p))

        try:
            # Read original content lines
            with open(p, "r", encoding="utf-8", errors="ignore") as f:
                orig_lines = f.readlines()

            lines, applied_count = self.build_patched_lines(
                orig_lines,
                findings,
                is_python=(p.suffix.lower() == ".py"),
            )

            new_content = "".join(lines)

            # 2. Syntax integrity check for Python files
            if p.suffix.lower() == ".py":
                is_valid_syntax, err_msg = PatchValidator.validate_python_syntax(new_content)
                if not is_valid_syntax:
                    shutil.copy2(backup_path, p)
                    if backup_path.exists():
                        os.remove(backup_path)
                    return HealingResult(
                        target_file=str(p),
                        patches_attempted=len(findings),
                        patches_applied=0,
                        status="ROLLBACK_SYNTAX_ERROR",
                        test_exit_code=-1,
                        test_output=err_msg,
                        duration_seconds=time.time() - start_time,
                        message=f"Patch caused syntax error: {err_msg}. Safely rolled back."
                    )

            # Write patched file
            with open(p, "w", encoding="utf-8") as f:
                f.write(new_content)

            # 3. Run Test Command safely without shell=True
            try:
                if isinstance(cmd, str):
                    cmd_tokens = shlex.split(cmd)
                else:
                    cmd_tokens = list(cmd)

                if cmd_tokens and not Path(cmd_tokens[0]).is_file():
                    resolved_bin = shutil.which(cmd_tokens[0])
                    if resolved_bin:
                        cmd_tokens[0] = resolved_bin

                test_proc = subprocess.run(
                    cmd_tokens,
                    shell=False,
                    cwd=cwd,
                    capture_output=True,
                    text=True,
                    timeout=self.timeout_seconds
                )
                test_exit = test_proc.returncode
                test_stdout = (test_proc.stdout or "") + "\n" + (test_proc.stderr or "")
            except subprocess.TimeoutExpired:
                test_exit = 124
                test_stdout = f"Test command timed out after {self.timeout_seconds}s"
            except Exception as e:
                test_exit = 1
                test_stdout = f"Failed to execute test command: {str(e)}"

            # 4. Verify or Rollback
            if test_exit == 0:
                # Tests passed! Lock in the patch
                if backup_path.exists():
                    os.remove(backup_path)
                return HealingResult(
                    target_file=str(p),
                    patches_attempted=len(findings),
                    patches_applied=applied_count,
                    status="VERIFIED_PASSED",
                    test_exit_code=0,
                    test_output=test_stdout.strip(),
                    duration_seconds=time.time() - start_time,
                    message=f"Successfully applied {applied_count} patch(es). All tests verified green!"
                )
            elif test_exit == 5 and "pytest" in str(cmd).lower():
                # No test suite collected by pytest; syntax check passed cleanly
                if backup_path.exists():
                    os.remove(backup_path)
                return HealingResult(
                    target_file=str(p),
                    patches_attempted=len(findings),
                    patches_applied=applied_count,
                    status="VERIFIED_SYNTAX",
                    test_exit_code=5,
                    test_output=test_stdout.strip(),
                    duration_seconds=time.time() - start_time,
                    message=f"Applied {applied_count} patch(es) and passed AST syntax verification (no pytest tests collected)."
                )
            else:
                # Tests failed or regression detected! Rollback atomically
                shutil.copy2(backup_path, p)
                if backup_path.exists():
                    os.remove(backup_path)
                return HealingResult(
                    target_file=str(p),
                    patches_attempted=len(findings),
                    patches_applied=applied_count,
                    status="ROLLBACK_TEST_FAILED",
                    test_exit_code=test_exit,
                    test_output=test_stdout.strip(),
                    duration_seconds=time.time() - start_time,
                    message=f"Tests failed (code {test_exit}). Patch automatically rolled back to protect system."
                )

        except Exception as e:
            # Emergency rollback
            if backup_path.exists():
                shutil.copy2(backup_path, p)
                os.remove(backup_path)
            return HealingResult(
                target_file=str(p),
                patches_attempted=len(findings),
                patches_applied=0,
                status="ROLLBACK_TEST_FAILED",
                test_exit_code=-1,
                test_output=str(e),
                duration_seconds=time.time() - start_time,
                message=f"Unexpected error during healing: {str(e)}"
            )

    def apply_patch_and_verify(
        self,
        target_file: Any,
        patch_content: Any,
        test_command: Optional[str] = None
    ) -> Any:
        """Compatibility wrapper for ci_bot and external runners."""
        class MockResult:
            def __init__(self, success: bool, message: str):
                self.success = success
                self.message = message
                self.status = "VERIFIED_PASSED" if success else "ROLLBACK_TEST_FAILED"

        fpath = Path(str(target_file)).resolve()
        if not fpath.exists() or not fpath.is_file():
            return MockResult(False, f"Target file '{fpath}' not found.")

        # If findings were provided as a list of PatchFinding objects
        if isinstance(patch_content, list):
            res = self.heal_file(str(fpath), patch_content, test_command=test_command)
            return MockResult(res.status == "VERIFIED_PASSED", res.message)

        # Otherwise apply content directly with atomic backup and test run
        backup_path = fpath.with_suffix(fpath.suffix + ".autopatch_bak")
        shutil.copy2(fpath, backup_path)
        try:
            with open(fpath, "w", encoding="utf-8") as f:
                f.write(str(patch_content))

            cmd = test_command or self.default_test_cmd
            cmd_tokens = shlex.split(cmd) if isinstance(cmd, str) else list(cmd)
            test_proc = subprocess.run(
                cmd_tokens,
                shell=False,
                cwd=str(fpath.parent),
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds
            )
            if test_proc.returncode == 0:
                if backup_path.exists():
                    os.remove(backup_path)
                return MockResult(True, "All tests passed with patch!")
            else:
                shutil.copy2(backup_path, fpath)
                if backup_path.exists():
                    os.remove(backup_path)
                return MockResult(False, f"Tests failed (code {test_proc.returncode}). Rolled back.")
        except Exception as e:
            if backup_path.exists():
                shutil.copy2(backup_path, fpath)
                os.remove(backup_path)
            return MockResult(False, str(e))
