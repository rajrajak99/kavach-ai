"""
Kavach AI — TypeScript & JavaScript Security Scanner
Detects Command Injection (CWE-78), SQL Injection in ORMs (CWE-89),
DOM Cross-Site Scripting (CWE-79), and Insecure Deserialization (CWE-502).
"""

import re
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from core.remediation import synthesize_secret_replacement, synthesize_ts_sqli_fix

@dataclass
class TSFinding:
    severity: str
    category: str
    file_path: str
    line_number: int
    cwe_id: str
    explanation: str
    vulnerable_snippet: str
    remediation_patch: str

class TSScanner:
    """
    Sub-16ms Static Analyzer for TypeScript and JavaScript codebases.
    """

    CMD_INJ_PATTERNS = [
        re.compile(r"""child_process\.(exec|execSync)\s*\(\s*([`"'].*?[\${].*?[`"']|[a-zA-Z0-9_]+)"""),
        re.compile(r"""\b(?:exec|execSync)\s*\(\s*`[^`]*\${[^}]+}[^`]*`"""),
    ]

    SQLI_PATTERNS = [
        re.compile(r"""(?:sequelize|prisma|db)\.\$?(?:query|queryRawUnsafe|executeRawUnsafe)\s*\(\s*`[^`]*\${[^}]+}[^`]*`"""),
        re.compile(r"""(?:sequelize|prisma|db)\.\$?(?:query|queryRawUnsafe|executeRawUnsafe)\s*\(\s*["'].*?["']\s*\+\s*[a-zA-Z0-9_]+"""),
    ]

    XSS_PATTERNS = [
        re.compile(r"""dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:\s*([^}]+)\s*\}\s*\}"""),
        re.compile(r"""v-html\s*=\s*["']([^"']+)["']"""),
    ]

    DESERIALIZE_PATTERNS = [
        re.compile(r"""\b(?:serialize|node-serialize)\.unserialize\s*\("""),
    ]

    SSRF_PATTERNS = [
        re.compile(r"""\b(?:fetch|axios\.(?:get|post|put|delete|patch|request))\s*\(\s*(?:`(?:https?:\/\/)?\$\{[^}]+\}[^`]*`|[a-zA-Z_$][a-zA-Z0-9_$.]*(?:\s*\+|\s*,|\s*\)))"""),
    ]

    TLS_BYPASS_PATTERNS = [
        re.compile(r"""rejectUnauthorized\s*:\s*false\b"""),
        re.compile(r"""NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']0["']"""),
    ]

    SECRET_PATTERNS = [
        (re.compile(r"""["'](sk_(?:live|test)_[0-9a-zA-Z]{24,})["']"""), 'Stripe Secret Key'),
        (re.compile(r"""["'](gh[pousr]_[0-9a-zA-Z]{36,})["']"""), 'GitHub Personal Access Token'),
        (re.compile(r"""["'](AKIA[0-9A-Z]{16})["']"""), 'AWS Access Key ID'),
    ]

    def scan_code(self, code: str, file_path: str = "app.ts") -> List[TSFinding]:
        findings: List[TSFinding] = []
        lines = code.splitlines()

        for idx, line in enumerate(lines, 1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("/*") or not stripped:
                continue

            # 1. Command Injection (CWE-78)
            for pat in self.CMD_INJ_PATTERNS:
                m_cmd = pat.search(line)
                if m_cmd:
                    arg_raw = (m_cmd.group(1) if m_cmd.lastindex else "cmdArg").strip("`'\" ")
                    findings.append(TSFinding(
                        severity="CRITICAL",
                        category="COMMAND_INJECTION",
                        file_path=file_path,
                        line_number=idx,
                        cwe_id="CWE-78",
                        explanation="Arbitrary Command Injection via child_process.exec with untrusted input string. Attacker can execute system commands.",
                        vulnerable_snippet=line.strip(),
                        remediation_patch=f'// Safe parameterized process execution without shell\nchild_process.execFile("command", [String({arg_raw})]);'
                    ))
                    break

            # 2. SQL Injection in Node ORMs (CWE-89)
            for pat in self.SQLI_PATTERNS:
                if pat.search(line):
                    ctx_patch = synthesize_ts_sqli_fix(line) or '// Safe parameterized SQL query\nawait db.query("SELECT ... WHERE id = $1", [id]);'
                    findings.append(TSFinding(
                        severity="CRITICAL",
                        category="SQL_INJECTION",
                        file_path=file_path,
                        line_number=idx,
                        cwe_id="CWE-89",
                        explanation="Unmitigated SQL Injection via template literal query interpolation in Node.js ORM/client.",
                        vulnerable_snippet=line.strip(),
                        remediation_patch=ctx_patch.strip()
                    ))
                    break

            # 3. DOM Cross-Site Scripting (CWE-79)
            if not re.search(r'\b(DOMPurify\.sanitize|sanitize|escapeHtml|sanitizeHtml)\s*\(', line):
                for pat in self.XSS_PATTERNS:
                    m_xss = pat.search(line)
                    if m_xss:
                        expr_xss = (m_xss.group(1) if m_xss.lastindex else "content").strip()
                        findings.append(TSFinding(
                            severity="HIGH",
                            category="CROSS_SITE_SCRIPTING",
                            file_path=file_path,
                            line_number=idx,
                            cwe_id="CWE-79",
                            explanation="DOM Cross-Site Scripting (XSS) via unescaped HTML injection. Can allow session hijacking and DOM manipulation.",
                            vulnerable_snippet=line.strip(),
                            remediation_patch=f"dangerouslySetInnerHTML={{{{ __html: DOMPurify.sanitize({expr_xss}) }}}}"
                        ))
                        break

            # 4. Insecure Deserialization (CWE-502)
            for pat in self.DESERIALIZE_PATTERNS:
                if pat.search(line):
                    findings.append(TSFinding(
                        severity="CRITICAL",
                        category="INSECURE_DESERIALIZATION",
                        file_path=file_path,
                        line_number=idx,
                        cwe_id="CWE-502",
                        explanation="Insecure deserialization via serialize.unserialize() executes arbitrary code upon parsing untrusted payloads.",
                        vulnerable_snippet=line.strip(),
                        remediation_patch='// Avoid serialize.unserialize(); use JSON.parse() with strict schema validation'
                    ))
                    break

            # 5. Server-Side Request Forgery / SSRF (CWE-918)
            for pat in self.SSRF_PATTERNS:
                if pat.search(line) and not re.search(r'\b(?:allowlist|whitelist|allowedHosts|isSafeUrl|validateUrl)\b', line):
                    findings.append(TSFinding(
                        severity="CRITICAL",
                        category="SSRF_INJECTION",
                        file_path=file_path,
                        line_number=idx,
                        cwe_id="CWE-918",
                        explanation="Dynamic user-controlled URL passed to outbound HTTP client (fetch/axios) allows SSRF against internal services and cloud metadata endpoints.",
                        vulnerable_snippet=line.strip(),
                        remediation_patch='// Enforce URL allowlist before outbound request\n// validateAllowedOrigin(targetUrl);'
                    ))
                    break

            # 6. Disabled TLS Certificate Verification (CWE-295)
            for pat in self.TLS_BYPASS_PATTERNS:
                if pat.search(line):
                    tls_fix = re.sub(r'rejectUnauthorized\s*:\s*false', 'rejectUnauthorized: true', line)
                    tls_fix = re.sub(r'NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["\']0["\']', 'NODE_TLS_REJECT_UNAUTHORIZED = "1"', tls_fix)
                    findings.append(TSFinding(
                        severity="CRITICAL",
                        category="TLS_VERIFICATION_DISABLED",
                        file_path=file_path,
                        line_number=idx,
                        cwe_id="CWE-295",
                        explanation="Disabling TLS certificate validation exposes outbound requests to Man-in-the-Middle (MitM) interception.",
                        vulnerable_snippet=line.strip(),
                        remediation_patch=tls_fix.strip()
                    ))
                    break

            # 7. Hardcoded Secret (CWE-798)
            for pat, sec_name in self.SECRET_PATTERNS:
                if pat.search(line):
                    sec_fix = synthesize_secret_replacement(line, language="typescript") or 'process.env.API_SECRET ?? ""'
                    findings.append(TSFinding(
                        severity="CRITICAL",
                        category="HARDCODED_SECRET",
                        file_path=file_path,
                        line_number=idx,
                        cwe_id="CWE-798",
                        explanation=f"Hardcoded {sec_name} in JavaScript/TypeScript file.",
                        vulnerable_snippet=line.strip(),
                        remediation_patch=sec_fix.strip()
                    ))
                    break

        return findings
