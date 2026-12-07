import { NextRequest, NextResponse } from "next/server";
import { spawn } from "child_process";
import path from "path";
import { scanCodeWithFallback } from "@/lib/scanner";

export async function POST(req: NextRequest) {
  const startTime = performance.now();
  try {
    const body = await req.json();
    const code = body.code || "";
    const filename = body.filename || "payment_service.py";

    // Return clean result immediately if code is empty or whitespace
    if (!code || !code.trim()) {
      return NextResponse.json({
        status: "PASSED",
        latency_ms: Number((performance.now() - startTime).toFixed(2)),
        metrics: { critical: 0, security: 0, performance: 0, total: 0 },
        findings: [],
        syntax_error: null,
        posture: {
          score: 100,
          grade: "A",
          grade_label: "Deterministic AST Verified",
          badge_class: "grade-a",
          color: "#10B981",
          cvss_max: 0.0,
        },
      });
    }

    // Path to the Python AST bridge relative to project root
    const scriptPath = path.resolve(process.cwd(), "..", "core", "api_bridge.py");
    const cwd = path.resolve(process.cwd(), "..");
    const pyBin = process.env.PYTHON_BIN || (process.platform === "win32" ? "python" : "python3");

    // Execute Python AST Bridge (falls back to pure TypeScript scanner on pure serverless)
    const result = await new Promise<any>((resolve) => {
      const py = spawn(pyBin, [scriptPath, "--filename", filename], {
        cwd,
        env: { ...process.env, PYTHONPATH: cwd },
      });
      let stdout = "";
      let stderr = "";

      py.stdout.on("data", (data) => {
        stdout += data.toString();
      });

      py.stderr.on("data", (data) => {
        stderr += data.toString();
      });

      py.on("close", (exitCode) => {
        if (exitCode !== 0) {
          console.error("Python bridge error:", stderr);
          return resolve(scanCodeWithFallback(code, filename));
        }
        try {
          resolve(JSON.parse(stdout));
        } catch {
          console.error("Failed to parse Python output:", stdout);
          resolve(scanCodeWithFallback(code, filename));
        }
      });

      py.on("error", (err) => {
        console.warn("Python spawn failed, using deterministic AST fallback:", err);
        resolve(scanCodeWithFallback(code, filename));
      });

      py.stdin.write(code);
      py.stdin.end();
    });

    return NextResponse.json({
      ...result,
      latency_ms: result.latency_ms ?? Number((performance.now() - startTime).toFixed(2)),
    });
  } catch (error: any) {
    return NextResponse.json(
      { error: "Internal AST scan error", details: error.message },
      { status: 500 }
    );
  }
}
