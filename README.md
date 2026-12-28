# Compliance Drift Auditor

[![CI](https://github.com/Rafael-Studio/compliance-drift-auditor/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Rafael-Studio/compliance-drift-auditor/actions/workflows/ci.yml)

A Python command-line tool that checks infrastructure snapshots against security controls
mapped to **ISO 27001:2022**, **NIST CSF 2.0** and **LGPD** (Brazil's data protection law),
and shows what has changed since an approved baseline.

It answers two questions about a JSON or YAML snapshot:

- **`audit`**: does it meet the defined controls?
- **`drift`**: what changed since the baseline, and which controls does that affect?

## Why it exists

Compliance is often reviewed at a point in time, while infrastructure changes every day. A
bucket made public or a backup switched off can go unnoticed until the next audit.

This tool turns those checks into code. Each technical check is written once, mapped to all
three frameworks, and can run in a pipeline whenever a new snapshot is exported.

> **Disclaimer:** results are technical evidence to support an audit. They are not a formal
> certification, legal advice or proof of compliance with any framework.

## Quickstart

You need Python 3.12 or later and Git.

```sh
git clone https://github.com/Rafael-Studio/compliance-drift-auditor.git
cd compliance-drift-auditor
```

Windows (PowerShell):

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install .
```

If PowerShell blocks the activation script, allow scripts for the current window only, then
activate again:

```powershell
Set-ExecutionPolicy -Scope Process RemoteSigned
```

macOS or Linux:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install .
```

## Usage

The [examples](examples/) folder has two synthetic snapshots: an approved
[baseline](examples/baseline.yaml), and the [same environment](examples/drifted.yaml) after
unapproved changes.

### Audit a snapshot

The baseline meets every control:

```sh
compliance-drift-auditor audit examples/baseline.yaml
```

```text
No findings
```

The drifted snapshot does not:

```sh
compliance-drift-auditor audit examples/drifted.yaml
```

```text
Findings: 4

[CRITICAL] STORAGE-002: Storage must not allow public access
  Resource:   customer-documents
  Property:   public_access (unexpected value)
  Frameworks: ISO 27001:2022 A.8.3; NIST CSF 2.0 PR.AA-05; LGPD Art. 46

[HIGH] STORAGE-001: Storage must be encrypted at rest
  Resource:   audit-logs
  Property:   encryption_at_rest (missing property)
  Frameworks: ISO 27001:2022 A.8.24; NIST CSF 2.0 PR.DS-01; LGPD Art. 46

[HIGH] DB-002: Databases must have automated backups
  Resource:   customer-db
  Property:   automated_backups (unexpected value)
  Frameworks: ISO 27001:2022 A.8.13; NIST CSF 2.0 PR.DS-11; LGPD Art. 46

[CRITICAL] IAM-001: Privileged accounts must use multi-factor authentication
  Resource:   cloud-admin
  Property:   mfa_enabled (unexpected value)
  Frameworks: ISO 27001:2022 A.8.5; NIST CSF 2.0 PR.AA-03; LGPD Art. 46
```

`audit-logs` fails because the snapshot no longer says whether it is encrypted. Missing
evidence is a finding, not a pass.

### Detect drift

```sh
compliance-drift-auditor drift examples/baseline.yaml examples/drifted.yaml
```

```text
Changes: 7 (controls affected: 4)

Property changed: analytics-db
  Property: owner
  Affected controls: none

Property removed: audit-logs
  Property: encryption_at_rest
  Affected control: STORAGE-001 (ISO 27001:2022 A.8.24; NIST CSF 2.0 PR.DS-01; LGPD Art. 46)

Property changed: cloud-admin
  Property: mfa_enabled
  Affected control: IAM-001 (ISO 27001:2022 A.8.5; NIST CSF 2.0 PR.AA-03; LGPD Art. 46)

Property changed: customer-db
  Property: automated_backups
  Affected control: DB-002 (ISO 27001:2022 A.8.13; NIST CSF 2.0 PR.DS-11; LGPD Art. 46)

Property changed: customer-documents
  Property: public_access
  Affected control: STORAGE-002 (ISO 27001:2022 A.8.3; NIST CSF 2.0 PR.AA-05; LGPD Art. 46)

Resource removed: legacy-exports
  Affected control: STORAGE-001 (ISO 27001:2022 A.8.24; NIST CSF 2.0 PR.DS-01; LGPD Art. 46)
  Affected control: STORAGE-002 (ISO 27001:2022 A.8.3; NIST CSF 2.0 PR.AA-05; LGPD Art. 46)

Resource added: marketing-assets
  Affected control: STORAGE-001 (ISO 27001:2022 A.8.24; NIST CSF 2.0 PR.DS-01; LGPD Art. 46)
  Affected control: STORAGE-002 (ISO 27001:2022 A.8.3; NIST CSF 2.0 PR.AA-05; LGPD Art. 46)
```

Every change is reported, including those that affect no control. An affected control needs
to be checked again; it has not necessarily failed.

### JSON output

Both commands accept `--format json` for use by other tools:

```sh
compliance-drift-auditor audit examples/drifted.yaml --format json
```

Shortened here to the first of four findings:

```json
{
  "command": "audit",
  "summary": {
    "resources": 6,
    "findings": 4,
    "not_evaluated": 0
  },
  "findings": [
    {
      "resource_id": "customer-documents",
      "property": "public_access",
      "reason": "unexpected_value",
      "control": {
        "id": "STORAGE-002",
        "title": "Storage must not allow public access",
        "severity": "critical",
        "frameworks": {
          "iso_27001_2022": ["A.8.3"],
          "nist_csf_2_0": ["PR.AA-05"],
          "lgpd": ["Art. 46"]
        }
      }
    }
  ],
  "not_evaluated": []
}
```

```sh
compliance-drift-auditor drift examples/baseline.yaml examples/drifted.yaml --format json
```

Shortened here to the second of seven changes:

```json
{
  "command": "drift",
  "summary": {
    "changes": 7,
    "affected_controls": 4
  },
  "changes": [
    {
      "resource_id": "audit-logs",
      "type": "property_removed",
      "property": "encryption_at_rest",
      "affected_controls": [
        {
          "id": "STORAGE-001",
          "title": "Storage must be encrypted at rest",
          "severity": "high",
          "frameworks": {
            "iso_27001_2022": ["A.8.24"],
            "nist_csf_2_0": ["PR.DS-01"],
            "lgpd": ["Art. 46"]
          }
        }
      ]
    }
  ]
}
```

### Exit codes

| Code | Meaning                                        |
| ---- | ---------------------------------------------- |
| `0`  | No findings, or no drift                       |
| `1`  | Findings or drift detected                     |
| `2`  | Invalid input, usage error or unexpected error |

A CI/CD step fails on any code other than `0`. Separate codes for `1` and `2` let a pipeline
tell a failed control from a failed run.

## Built-in controls

| Control       | Requirement                                         | ISO 27001:2022 | NIST CSF 2.0 | LGPD    |
| ------------- | --------------------------------------------------- | -------------- | ------------ | ------- |
| `STORAGE-001` | Storage is encrypted at rest                        | A.8.24         | PR.DS-01     | Art. 46 |
| `STORAGE-002` | Storage does not allow public access                | A.8.3          | PR.AA-05     | Art. 46 |
| `DB-001`      | Databases are encrypted at rest                     | A.8.24         | PR.DS-01     | Art. 46 |
| `DB-002`      | Databases have automated backups                    | A.8.13         | PR.DS-11     | Art. 46 |
| `IAM-001`     | Privileged accounts use multi-factor authentication | A.8.5          | PR.AA-03     | Art. 46 |

LGPD Art. 46 requires technical and administrative measures to protect personal data, but
does not name specific technologies. These controls support that duty; they do not fulfil it
on their own.

Controls are [YAML files](src/compliance_drift_auditor/controls/), so adding a check of this
kind needs no change to the engine.

## Security and design choices

- **Offline and read-only.** The tool makes no network calls, needs no cloud credentials and
  never changes the snapshots it reads.
- **Fails closed.** A missing property is a finding, an empty snapshot is rejected, and
  `"true"` or `1` does not pass as `true`.
- **Coverage gaps are visible.** `audit` lists resources that no control covers, instead of
  letting them look compliant.
- **No property values in output.** Reports name the resource and property, never the value,
  because it could be a secret. Resource IDs and property names are shown.
- **Strict parsing.** Snapshots are untrusted input. YAML is loaded with `yaml.safe_load`, and
  duplicate keys are rejected because parsers would silently keep only the last one, which
  could hide a bad setting.
- **Pure core.** Evaluation, drift detection and reporting have no side effects, which keeps
  them easy to test.
- **Hardened CI.** Every push to `main` and every pull request runs Ruff, pytest, Gitleaks,
  Semgrep and Trivy. Workflows have read-only permissions, and actions are pinned to a commit
  SHA.

[ARCHITECTURE.md](ARCHITECTURE.md) covers the modules, snapshot format and drift rules.

## Scope

The tool evaluates snapshots exported by other tools. It does not scan live cloud accounts or
fix what it finds. Snapshots must use the [documented format](ARCHITECTURE.md#snapshot-format).

## Development

Inside the virtual environment:

```sh
python -m pip install -e ".[dev]"
ruff check .
ruff format --check .
pytest
```

[CLAUDE.md](CLAUDE.md) sets out the engineering standards.

## License

[MIT](LICENSE)
