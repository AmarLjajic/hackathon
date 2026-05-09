# Saab Python General Coding Standards

## Language Version

- **Python 3.11+** required. Python 2 is end-of-life and banned.

## Type Annotations

All public functions **must** have complete type annotations:

```python
# ❌ Not acceptable
def process_data(data, config):
    ...

# ✅ Required
def process_data(data: list[dict], config: SaabConfig) -> ProcessResult:
    ...
```

## Logging

Never use `print()` or the stdlib `logging` module directly in production code:

```python
# ❌ Banned
import logging
logger = logging.getLogger(__name__)

# ✅ Required — routes to Saab SIEM
from saab.logging import SaabLogger
logger = SaabLogger(__name__)
```

## Error Handling

All exceptions must be caught, logged, and re-raised or handled:

```python
try:
    result = do_risky_operation()
except SaabServiceError as e:
    logger.error("Operation failed", error=str(e), context=ctx)
    raise
```

## Forbidden Builtins

| Call | Reason | Alternative |
|---|---|---|
| `eval()` | Code injection | Refactor logic |
| `exec()` | Code injection | Refactor logic |
| `pickle.loads()` | Unsafe deserialization | `json` or `saab.serialization` |
| `yaml.load()` | Code execution risk | `yaml.safe_load()` |
| `os.system()` | Shell injection | `subprocess` with list args |
| `subprocess(shell=True)` | Shell injection | `subprocess(shell=False)` |

## Complexity Limits

- Max **cyclomatic complexity**: 10 per function (enforced by CI)
- Max **function length**: 50 lines
- Max **file length**: 500 lines

## Secrets Management

```python
# ❌ BANNED — hardcoded secrets
DB_PASSWORD = "supersecret123"

# ✅ Required
from saab.vault import get_secret
DB_PASSWORD = get_secret("prod/database/password")
```
