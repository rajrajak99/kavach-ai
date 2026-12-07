"""
Kavach AI — Custom Rules & Policy Engine (.kavach.yml / .kavach.yaml).
Allows engineering teams and CTOs to define repo-specific security rules,
severity overrides, and exclusion paths with zero third-party dependencies required.
"""

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


@dataclass
class CustomRule:
    id: str
    pattern: str
    severity: str = "SECURITY"
    cwe_id: str = "KAVACH-CUSTOM"
    message: str = "Custom security policy violation"
    languages: List[str] = field(default_factory=lambda: ["*"])
    suggestion: Optional[str] = None
    explanation: Optional[str] = None


@dataclass
class CustomPolicyConfig:
    rules: List[CustomRule] = field(default_factory=list)
    exclude_paths: List[str] = field(default_factory=list)
    severity_overrides: Dict[str, str] = field(default_factory=dict)
    source_path: Optional[str] = None


def _strip_yaml_comment(line: str) -> str:
    """Strip inline # comments outside single/double quotes."""
    in_quote: Optional[str] = None
    for idx, ch in enumerate(line):
        if ch in ("'", '"') and (idx == 0 or line[idx - 1] != "\\"):
            if in_quote is None:
                in_quote = ch
            elif in_quote == ch:
                in_quote = None
        elif ch == "#" and in_quote is None:
            return line[:idx]
    return line


def _parse_scalar(val: str) -> Any:
    """Parse scalar YAML/JSON values into native Python types."""
    s = val.strip()
    if not s:
        return ""
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(item) for item in inner.split(",")]
    if s.startswith('"') and s.endswith('"'):
        return s[1:-1].replace("\\\\", "\\")
    if s.startswith("'") and s.endswith("'"):
        return s[1:-1]
    low = s.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    return s


def _fallback_parse_kavach_yaml(text: str) -> Dict[str, Any]:
    """Minimal dependency-free parser supporting standard .kavach.yml policy structure."""
    data: Dict[str, Any] = {"rules": [], "exclude_paths": [], "severity_overrides": {}}
    section: Optional[str] = None
    current_rule: Optional[Dict[str, Any]] = None

    for raw_line in text.splitlines():
        cleaned = _strip_yaml_comment(raw_line).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip())
        stripped = cleaned.strip()

        if indent == 0 and stripped.endswith(":"):
            key = stripped[:-1].strip()
            if current_rule is not None:
                data["rules"].append(current_rule)
                current_rule = None
            section = key if key in data else None
            continue

        if section == "exclude_paths" and stripped.startswith("- "):
            data["exclude_paths"].append(str(_parse_scalar(stripped[2:])))
        elif section == "severity_overrides" and ":" in stripped:
            k, v = stripped.split(":", 1)
            data["severity_overrides"][k.strip().strip("'\"")] = str(_parse_scalar(v)).upper()
        elif section == "rules":
            if stripped.startswith("- "):
                if current_rule is not None:
                    data["rules"].append(current_rule)
                current_rule = {}
                rest = stripped[2:].strip()
                if ":" in rest:
                    k, v = rest.split(":", 1)
                    current_rule[k.strip()] = _parse_scalar(v)
            elif current_rule is not None and ":" in stripped:
                k, v = stripped.split(":", 1)
                current_rule[k.strip()] = _parse_scalar(v)

    if current_rule is not None:
        data["rules"].append(current_rule)

    return data


def _parse_policy_document(text: str) -> Dict[str, Any]:
    """Parse JSON, PyYAML (if available), or fallback YAML subset safely."""
    stripped = text.strip()
    if not stripped:
        return {}
    if stripped.startswith("{"):
        return json.loads(stripped)
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(text)
        return loaded if isinstance(loaded, dict) else {}
    except ImportError:
        return _fallback_parse_kavach_yaml(text)
    except Exception:
        return _fallback_parse_kavach_yaml(text)


def discover_policy_file(start_path: Optional[Path] = None) -> Optional[Path]:
    """Walk upward from start_path (default cwd) to locate .kavach.yml or .kavach.yaml."""
    cur = (start_path or Path.cwd()).resolve()
    if cur.is_file():
        cur = cur.parent
    for directory in (cur, *cur.parents):
        for candidate in (".kavach.yml", ".kavach.yaml"):
            cfg = directory / candidate
            if cfg.is_file():
                return cfg
    return None


def load_custom_policy_from_text(raw_text: str, source_label: str = "inline:.kavach.yml") -> CustomPolicyConfig:
    """Parse and validate custom Kavach rules and org policy overrides from raw YAML/JSON text."""
    try:
        doc = _parse_policy_document(raw_text or "")
    except Exception:
        return CustomPolicyConfig()

    rules: List[CustomRule] = []
    for idx, item in enumerate(doc.get("rules") or [], 1):
        if not isinstance(item, dict):
            continue
        pattern = str(item.get("pattern") or "").strip()
        if not pattern:
            continue
        try:
            re.compile(pattern)
        except re.error:
            continue

        langs_raw = item.get("languages") or item.get("language") or ["*"]
        if isinstance(langs_raw, str):
            langs = [langs_raw.lower().strip()]
        else:
            langs = [str(l).lower().strip() for l in langs_raw]

        sev = str(item.get("severity") or "SECURITY").upper()
        if sev not in ("CRITICAL", "SECURITY", "HIGH", "PERFORMANCE"):
            sev = "SECURITY"
        if sev == "HIGH":
            sev = "CRITICAL"

        fix_val = item.get("suggestion") if item.get("suggestion") is not None else item.get("fix")
        rule_id = str(item.get("id") or f"CUSTOM-{idx:03d}").strip()
        rules.append(
            CustomRule(
                id=rule_id,
                pattern=pattern,
                severity=sev,
                cwe_id=str(item.get("cwe_id") or rule_id).strip(),
                message=str(item.get("message") or f"Custom policy rule triggered: {rule_id}").strip(),
                languages=langs,
                suggestion=str(fix_val) if fix_val is not None else None,
                explanation=str(item["explanation"]) if item.get("explanation") is not None else None,
            )
        )

    excludes = [str(x).strip() for x in (doc.get("exclude_paths") or []) if str(x).strip()]
    overrides = {
        str(k).strip().upper(): str(v).strip().upper()
        for k, v in (doc.get("severity_overrides") or {}).items()
        if str(v).strip()
    }

    return CustomPolicyConfig(
        rules=rules,
        exclude_paths=excludes,
        severity_overrides=overrides,
        source_path=source_label,
    )


def load_custom_policy(config_path: Optional[str] = None, start_path: Optional[Path] = None) -> CustomPolicyConfig:
    """Load and validate custom Kavach rules and org policy overrides."""
    cfg_file = Path(config_path).resolve() if config_path else discover_policy_file(start_path)
    if not cfg_file or not cfg_file.is_file():
        return CustomPolicyConfig()

    try:
        raw_text = cfg_file.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return CustomPolicyConfig()

    return load_custom_policy_from_text(raw_text, source_label=str(cfg_file))


def evaluate_custom_rules_on_line(
    line_str: str,
    line_num: int,
    language: str,
    policy: Optional[CustomPolicyConfig],
) -> List[Tuple[CustomRule, str]]:
    """Evaluate compiled custom rules on a single added line, returning (rule, suggested_line)."""
    if not policy or not policy.rules:
        return []

    stripped = line_str.strip()
    if not stripped or stripped.startswith(("#", "//", "/*")):
        return []

    lang_norm = (language or "").lower()
    lang_aliases = {lang_norm}
    if lang_norm in ("javascript", "typescript", "js", "ts"):
        lang_aliases.update({"javascript", "typescript", "js", "ts"})

    matches: List[Tuple[CustomRule, str]] = []
    for rule in policy.rules:
        if "*" not in rule.languages and not any(l in lang_aliases for l in rule.languages):
            continue
        m = re.search(rule.pattern, line_str)
        if not m:
            continue
        indent = line_str[: len(line_str) - len(line_str.lstrip())]
        if rule.suggestion is not None:
            try:
                fixed_body = m.expand(rule.suggestion)
            except Exception:
                fixed_body = rule.suggestion
            suggested = fixed_body if fixed_body.startswith((" ", "\t")) else f"{indent}{fixed_body}"
        else:
            suggested = f"{indent}# TODO({rule.id}): {rule.message}\n{line_str}"
        matches.append((rule, suggested))

    return matches
