# CLAUDE.md

Engineering standards for the Compliance Drift Auditor, a Python CLI that evaluates
infrastructure snapshots against ISO 27001, NIST CSF 2.0 and LGPD controls.

## Architecture

- Read [ARCHITECTURE.md](ARCHITECTURE.md) before making structural changes.
- When a change affects modules, data flow, commands or exit codes, update
  `ARCHITECTURE.md` in the same commit.

## Code

- Python 3.12+ (CI targets 3.12), with type hints on all functions.
- Ruff is the only linter and formatter. Fix findings rather than suppressing them;
  any `noqa` needs a reason beside it.
- Prefer the standard library. Each new dependency needs a clear justification.
- Keep evaluation logic pure: file access and printing stay at the edges.

## Tests

- pytest, with tests in `tests/` mirroring the package layout.
- Every control check has at least one passing and one failing case.
- Bug fixes start with a test that reproduces the bug.

## Security

- Never commit secrets, credentials or real infrastructure data. Test snapshots are synthetic.
- Treat snapshots as untrusted input: parse YAML with `yaml.safe_load` and validate before use.
- Never print suspected secret values in reports, logs or error messages.

## Checks before committing

```sh
ruff check .
ruff format --check .
pytest
```

## CI (GitHub Actions)

These gates run on every pull request and on pushes to `main`, as defined in
[ci.yml](.github/workflows/ci.yml).

| Gate     | Purpose                                        |
| -------- | ---------------------------------------------- |
| Ruff     | Linting and formatting                         |
| pytest   | Tests                                          |
| Gitleaks | Secret scanning                                |
| Semgrep  | Static analysis                                |
| Trivy    | Vulnerable dependencies and misconfigurations  |

Workflows use least-privilege `permissions` and pin third-party actions to a commit SHA.
