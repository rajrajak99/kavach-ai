"""
Reproducible local AST & CLI benchmark for Kavach AI.

Run directly from repository root:
    python scripts/benchmark_local.py
"""

import time
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core.diff_parser import DiffParser
from core.surgical_analyzer import SurgicalAnalyzer


def measure_ast_engine(label: str, paths: list[Path]) -> None:
    """Measure pure in-memory AST parsing and analysis throughput."""
    parser = DiffParser()
    analyzer = SurgicalAnalyzer()
    sources = [(str(p), p.read_text(encoding="utf-8", errors="replace")) for p in paths]
    loc = sum(len(code.splitlines()) for _, code in sources)

    t0 = time.perf_counter()
    findings = 0
    for name, code in sources:
        diff = parser.parse_raw_snippet(name, code)
        findings += len(analyzer.analyze_file_diff(diff))
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    loc_per_sec = loc / (elapsed_ms / 1000.0) if elapsed_ms > 0 else 0.0
    print(f"[AST] {label}: {len(paths)} files, {loc:,} LOC -> {elapsed_ms:.1f} ms ({loc_per_sec:,.0f} LOC/s), findings={findings}")


def measure_cli(target: str) -> None:
    """Measure end-to-end CLI wall-clock runtime including Python startup."""
    t0 = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, str(ROOT / "cli.py"), target, "--json"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    elapsed_s = time.perf_counter() - t0
    print(f"[CLI] {target}: exit={proc.returncode}, wall={elapsed_s:.3f}s")


def main() -> None:
    print("Kavach AI Reproducible Local Benchmark")
    print("=" * 48)
    measure_ast_engine(
        "samples/enterprise_vulnerable_system.py",
        [ROOT / "samples" / "enterprise_vulnerable_system.py"],
    )
    measure_ast_engine(
        "core/ (clean codebase sanity check)",
        sorted((ROOT / "core").rglob("*.py")),
    )
    measure_cli("samples/enterprise_vulnerable_system.py")
    measure_cli("samples/test_network.cpp")
    measure_cli("core/")


if __name__ == "__main__":
    main()
