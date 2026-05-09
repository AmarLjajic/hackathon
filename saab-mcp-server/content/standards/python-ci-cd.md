# Saab CI/CD Pipeline Standards

## Pipeline Stages (Mandatory)

Every Saab Python service must include this `.gitlab-ci.yml` structure:

```yaml
stages:
  - lint
  - test
  - security
  - compliance
  - build
  - deploy

lint:
  stage: lint
  script:
    - ruff check .
    - mypy . --strict

test:
  stage: test
  script:
    - pytest --cov=src --cov-report=xml
    - saab-coverage check --min=80

security:
  stage: security
  script:
    - semgrep --config saab://rules/python ci
    - trivy fs . --exit-code 1 --severity HIGH,CRITICAL

compliance:
  stage: compliance
  script:
    - saab-compliance-check --policy saab://policies/python-production
```

## Branch Protection

- `main` branch: requires 2 approvals + all CI stages green
- No direct pushes to `main`
- Feature branches: `feature/<ticket-id>-<description>`

## Deployment

- Container images must be based on `saab-registry.internal/base/python:3.11-secure`
- No outbound internet access from production containers
- All environment variables injected via Saab Vault at runtime
