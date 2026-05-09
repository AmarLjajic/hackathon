import json
import re
import os
from pathlib import Path
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("Saab Enterprise MCP")

CONTENT_DIR = Path(__file__).parent / "content"
STANDARDS_DIR = CONTENT_DIR / "standards"


def _load_standards(language: str, area: str) -> str | None:
    path = STANDARDS_DIR / f"{language}-{area}.md"
    if path.exists():
        return path.read_text(encoding="utf-8")
    return None


def _load_forbidden_libs() -> dict:
    path = CONTENT_DIR / "forbidden-libs.json"
    return json.loads(path.read_text(encoding="utf-8"))


def _load_architecture() -> dict:
    import yaml
    path = CONTENT_DIR / "architecture.yaml"
    return yaml.safe_load(path.read_text(encoding="utf-8"))


# ── Tools ─────────────────────────────────────────────────────────────────────

@mcp.tool()
def get_saab_standards(language: str, area: str) -> str:
    """
    Get Saab's internal coding standards for a given language and area.

    Args:
        language: Programming language (python, java, cpp, typescript)
        area: Standard area (auth, logging, architecture, data-handling, testing, ci-cd)

    Returns:
        Markdown document with coding standards and required patterns.
    """
    doc = _load_standards(language, area)
    if doc:
        return doc

    # Try general fallback
    general = _load_standards(language, "general")
    if general:
        return f"No specific standards for '{area}'. General {language} standards:\n\n{general}"

    available = [
        p.stem for p in STANDARDS_DIR.glob("*.md")
    ]
    return (
        f"No standards found for language='{language}', area='{area}'.\n"
        f"Available: {', '.join(available)}"
    )


@mcp.tool()
def validate_compliance(code: str, language: str = "python", filename: str = "code.py") -> dict:
    """
    Validate code against Saab's compliance requirements.
    Checks for banned libraries, missing audit logging, forbidden algorithms, and security anti-patterns.

    Args:
        code: Source code to validate
        language: Language of the code (default: python)
        filename: Filename hint for better error messages

    Returns:
        Dict with 'passed' (bool), 'violations' (list), 'warnings' (list), 'summary' (str)
    """
    forbidden = _load_forbidden_libs()
    violations = []
    warnings = []

    # Check banned imports
    for lib in forbidden.get("banned", []):
        pattern = lib.replace(".", r"\.")
        if re.search(rf"import\s+{pattern}|from\s+{pattern}", code):
            replacement = forbidden.get("use_instead", {}).get(lib, "a Saab-approved alternative")
            violations.append({
                "rule": "BANNED_LIBRARY",
                "severity": "HIGH",
                "detail": f"Banned import: '{lib}'. Use '{replacement}' instead.",
            })

    # Check banned JWT algorithms
    for algo in ["HS256", "HS384", "HS512"]:
        if algo in code:
            violations.append({
                "rule": "BANNED_CRYPTO_ALGORITHM",
                "severity": "HIGH",
                "detail": f"Algorithm '{algo}' is banned. Saab requires RS256 with key rotation.",
            })

    # Check for missing audit logging in auth code
    auth_keywords = ["login", "authenticate", "auth", "token", "jwt", "session"]
    is_auth_code = any(kw in code.lower() for kw in auth_keywords)
    if is_auth_code and "saab.audit" not in code and "log_auth_event" not in code:
        violations.append({
            "rule": "MISSING_AUDIT_LOG",
            "severity": "HIGH",
            "detail": (
                "Authentication code must emit audit events. "
                "Add: from saab.audit import log_auth_event"
            ),
        })

    # Check hardcoded secrets
    secret_patterns = [
        (r'(?i)(password|secret|api_key|token)\s*=\s*["\'][^"\']{4,}["\']', "HARDCODED_SECRET"),
        (r'(?i)Bearer\s+[A-Za-z0-9\-_\.]{20,}', "HARDCODED_TOKEN"),
    ]
    for pattern, rule in secret_patterns:
        if re.search(pattern, code):
            violations.append({
                "rule": rule,
                "severity": "CRITICAL",
                "detail": "Hardcoded secret detected. Use saab.vault.get_secret() instead.",
            })

    # Check dangerous builtins
    dangerous = {"eval(": "EVAL_USAGE", "exec(": "EXEC_USAGE", "pickle.loads": "PICKLE_USAGE"}
    for token, rule in dangerous.items():
        if token in code:
            violations.append({
                "rule": rule,
                "severity": "HIGH",
                "detail": f"Dangerous call '{token}' detected. Banned by Saab security policy.",
            })

    # Check subprocess with shell=True
    if re.search(r"subprocess\.\w+\(.*shell\s*=\s*True", code):
        violations.append({
            "rule": "SHELL_INJECTION_RISK",
            "severity": "HIGH",
            "detail": "subprocess with shell=True is banned. Use a list of args instead.",
        })

    # Warnings
    if "# type: ignore" in code or "# noqa" in code:
        warnings.append("Type/lint suppressions detected. Ensure they are justified.")

    if language == "python" and not re.search(r"def \w+\(.*\)\s*->", code):
        if "def " in code:
            warnings.append("Missing return type annotations. Saab requires type hints on all public functions.")

    passed = len(violations) == 0
    summary = (
        f"✅ COMPLIANT — {len(warnings)} warning(s)" if passed
        else f"❌ NON-COMPLIANT — {len(violations)} violation(s), {len(warnings)} warning(s)"
    )

    return {
        "passed": passed,
        "violations": violations,
        "warnings": warnings,
        "summary": summary,
        "filename": filename,
    }


@mcp.tool()
def scan_security(code: str, filename: str = "code.py") -> dict:
    """
    Scan code for security vulnerabilities using Saab's security ruleset.
    Covers OWASP Top 10, injection risks, insecure crypto, and Saab-specific policies.

    Args:
        code: Source code to scan
        filename: Filename for reporting

    Returns:
        Dict with 'findings' (list), 'risk_level' (str), 'summary' (str)
    """
    findings = []
    lines = code.splitlines()

    rules = [
        # (regex_pattern, severity, rule_id, message)
        (r"eval\s*\(", "HIGH", "SEC001", "Code injection risk via eval()"),
        (r"exec\s*\(", "HIGH", "SEC002", "Code injection risk via exec()"),
        (r"pickle\.loads?\s*\(", "HIGH", "SEC003", "Unsafe deserialization via pickle"),
        (r"yaml\.load\s*\([^,)]+\)", "HIGH", "SEC004", "Unsafe YAML load — use yaml.safe_load()"),
        (r"subprocess\.\w+\(.*shell\s*=\s*True", "HIGH", "SEC005", "Shell injection risk"),
        (r"SELECT.+FROM.+\+|f['\"].*SELECT.*\{", "HIGH", "SEC006", "Possible SQL injection — use parameterised queries"),
        (r"MD5|md5\(|hashlib\.md5", "MEDIUM", "SEC007", "MD5 is cryptographically broken — use SHA-256 or better"),
        (r"DES|3DES|RC4|Blowfish", "MEDIUM", "SEC008", "Deprecated cipher detected"),
        (r"random\.random\(\)|random\.randint", "MEDIUM", "SEC009", "Non-cryptographic RNG — use secrets module for security purposes"),
        (r"http://(?!localhost|127\.0\.0\.1)", "LOW", "SEC010", "Unencrypted HTTP in code — use HTTPS"),
        (r"verify\s*=\s*False", "HIGH", "SEC011", "SSL certificate verification disabled"),
        (r"DEBUG\s*=\s*True", "LOW", "SEC012", "Debug mode enabled — ensure disabled in production"),
        (r"(?i)password\s*=\s*['\"][^'\"]+['\"]", "CRITICAL", "SEC013", "Hardcoded password"),
        (r"(?i)secret_key\s*=\s*['\"][^'\"]+['\"]", "CRITICAL", "SEC014", "Hardcoded secret key"),
        (r"os\.system\s*\(", "HIGH", "SEC015", "os.system() is dangerous — use subprocess with list args"),
    ]

    for i, line in enumerate(lines, 1):
        for pattern, severity, rule_id, message in rules:
            if re.search(pattern, line, re.IGNORECASE):
                findings.append({
                    "rule_id": rule_id,
                    "severity": severity,
                    "line": i,
                    "message": message,
                    "code": line.strip(),
                })

    severity_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    if any(f["severity"] == "CRITICAL" for f in findings):
        risk_level = "CRITICAL"
    elif any(f["severity"] == "HIGH" for f in findings):
        risk_level = "HIGH"
    elif any(f["severity"] == "MEDIUM" for f in findings):
        risk_level = "MEDIUM"
    elif findings:
        risk_level = "LOW"
    else:
        risk_level = "CLEAR"

    summary = (
        f"🔒 CLEAR — No security issues found in {filename}"
        if risk_level == "CLEAR"
        else f"⚠️  {risk_level} risk — {len(findings)} finding(s) in {filename}"
    )

    return {
        "findings": sorted(findings, key=lambda f: severity_rank.get(f["severity"], 0), reverse=True),
        "risk_level": risk_level,
        "total_findings": len(findings),
        "summary": summary,
        "filename": filename,
    }


@mcp.tool()
def get_approved_libraries(language: str = "python") -> dict:
    """
    Get the list of Saab-approved and banned libraries for a given language.

    Args:
        language: Programming language (python, java, typescript)

    Returns:
        Dict with 'approved' list, 'banned' list, and 'use_instead' mapping.
    """
    data = _load_forbidden_libs()
    approved = data.get("approved", {}).get(language, [])
    return {
        "language": language,
        "approved": approved,
        "banned": data.get("banned", []),
        "use_instead": data.get("use_instead", {}),
        "note": "Always prefer Saab internal libraries (saab-*) over open-source equivalents.",
    }


# ── Resources ─────────────────────────────────────────────────────────────────

@mcp.resource("saab://standards/{language}/{area}")
def standards_resource(language: str, area: str) -> str:
    """Saab coding standards document."""
    doc = _load_standards(language, area)
    return doc or f"No standards found for {language}/{area}."


@mcp.resource("saab://forbidden-libs")
def forbidden_libs_resource() -> str:
    """Saab forbidden and approved library list."""
    return json.dumps(_load_forbidden_libs(), indent=2)


# ── Prompts ───────────────────────────────────────────────────────────────────

@mcp.prompt()
def saab_code_review(code: str, language: str = "python") -> str:
    """Prompt template for a Saab-compliant code review."""
    return (
        f"You are a senior Saab software engineer reviewing code for production readiness.\n\n"
        f"Review the following {language} code against Saab's standards:\n"
        f"1. Use validate_compliance() to check for policy violations\n"
        f"2. Use scan_security() to check for security issues\n"
        f"3. Use get_saab_standards() to check architectural alignment\n"
        f"4. Provide specific, actionable fixes for each issue found\n"
        f"5. Confirm when the code is production-ready\n\n"
        f"Code to review:\n```{language}\n{code}\n```"
    )


if __name__ == "__main__":
    mcp.run()
