# Saab Enterprise MCP Server

Adapts Cline AI Agent for Saab Software Production Environments.

Provides structured context, compliance validation, and security scanning so Cline can generate production-ready code that adheres to Saab's internal standards, integrates with CI/CD pipelines, and passes automated security and compliance checks.

## Tools

| Tool | Description |
|---|---|
| `get_saab_standards(language, area)` | Returns Saab's internal coding standards for a given language and area |
| `validate_compliance(code, language)` | Checks code against Saab policy: banned libraries, missing audit logging, forbidden algorithms |
| `scan_security(code, filename)` | Scans for OWASP Top 10 + Saab-specific security issues |
| `get_approved_libraries(language)` | Returns approved and banned library list |

## Resources

- `saab://standards/{language}/{area}` — Standards documents
- `saab://forbidden-libs` — Banned and approved library list

## Prompts

- `saab_code_review(code, language)` — Template for Saab compliance code review

## Setup

```bash
pip install -r requirements.txt
```

Configure Cline (`cline_mcp_settings.json`):

```json
{
  "mcpServers": {
    "saab-mcp": {
      "command": "python",
      "args": ["C:\\Users\\haril\\Desktop\\dev\\saab-mcp-server\\server.py"]
    }
  }
}
```

## Demo Flow

**Step 1 — Without MCP (baseline):**
Ask Cline to write an auth endpoint. Observe: generic JWT, banned library, no audit logging.

**Step 2 — With MCP (your POC):**
Cline calls `get_saab_standards("python", "auth")` first, generates compliant code, then validates with `validate_compliance()` and `scan_security()` before presenting the result.

**Step 3 — Show the gate:**
Feed the non-compliant code to `validate_compliance()` to show exactly what would have failed at the CI gate.
