# Saab Python Testing Standards

## Required Coverage

- **Minimum line coverage**: 80% (CI gate blocks merge below this)
- **Security-critical paths**: 100% coverage required
- Coverage reports via `saab-coverage` tool (wraps pytest-cov)

## Test Framework

```python
# Required: pytest + saab test utilities
import pytest
from saab.testing import SaabTestClient, mock_vault, mock_audit

# ✅ Example test structure
class TestAuthEndpoint:
    @mock_vault({"prod/database/password": "test-password"})
    @mock_audit()
    def test_login_success(self, client: SaabTestClient) -> None:
        response = client.post("/auth/login", json={"user": "test", "pass": "test"})
        assert response.status_code == 200
        assert "token" in response.json()
```

## Mocking Rules

- Never hit real Saab internal services in unit tests
- Use `saab.testing.mock_vault()` for secrets
- Use `saab.testing.mock_audit()` to capture audit events (and assert they were emitted)
- External HTTP calls must use `responses` library fixture

## Test Naming

```
test_<unit>_<condition>_<expected_result>
test_login_invalid_password_returns_401
test_token_expired_token_raises_AuthError
```

## CI Integration

Tests run automatically on every MR via GitLab CI. Pipeline stages:
1. `lint` — ruff + mypy
2. `test` — pytest
3. `coverage` — saab-coverage gate
4. `security` — semgrep Saab ruleset
5. `compliance` — saab-compliance-check
