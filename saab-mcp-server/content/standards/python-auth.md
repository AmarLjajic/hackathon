# Saab Python Authentication Standards

## Required Libraries

- **Use:** `saab-auth-lib >= 3.0` (internal — install via Saab PyPI mirror)
- **Never use:** `pyjwt`, `python-jose`, or any direct JWT library
- Wrapper: `from saab_auth import jwt, session, token`

## JWT / Token Standards

| Property | Required Value |
|---|---|
| Algorithm | **RS256 only** — HS256, HS384, HS512 are **banned** |
| Key source | `saab.vault.get_signing_key()` — never hardcoded |
| Key rotation | Automatic every 24h via `saab-auth-lib` |
| Token expiry | ≤ 15 min for interactive, ≤ 1h for service-to-service |
| Audience claim | Must include Saab service identifier |

## Mandatory Audit Logging

All authentication events MUST emit a structured audit event:

```python
from saab.audit import log_auth_event

log_auth_event(
    event_type="LOGIN_SUCCESS",   # or LOGIN_FAILURE, LOGOUT, TOKEN_REFRESH
    user_id=user_id,
    service="your-service-name",
    metadata={"ip": request.remote_addr},
)
```

Failure to include audit logging will cause the CI compliance gate to fail.

## Forbidden Patterns

```python
# ❌ NEVER DO THIS
import jwt
token = jwt.encode(payload, "my-secret", algorithm="HS256")

# ✅ CORRECT
from saab_auth import jwt as saab_jwt
token = saab_jwt.encode(payload, algorithm="RS256")  # key fetched automatically
```

## Session Management

- Use `saab_auth.session.create()` — never roll your own sessions
- Session IDs must be 256-bit cryptographically random
- Sessions must be invalidated on logout via `saab_auth.session.revoke(session_id)`
