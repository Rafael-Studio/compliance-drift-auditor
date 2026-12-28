# Architecture

> Status: all core modules are implemented, and both commands run end to end. Built-in
> controls cover storage, databases and privileged accounts.

## Purpose

The Compliance Drift Auditor is a command-line tool that answers two questions about an
infrastructure snapshot (JSON or YAML):

1. **Audit:** does it meet the defined controls?
2. **Drift:** what changed since an approved baseline, and which controls does that affect?

Results are technical evidence to support an audit. They do not certify compliance with
any framework.

## Data flow

```text
snapshot (JSON/YAML) ──> loader ──> evaluator / drift ──> report ──> exit code
                                           ^
                                           │
                                   controls/ (YAML)
```

## Components

```text
src/compliance_drift_auditor/
├── cli.py         Parses arguments, connects the modules, sets the exit code
├── loader.py      Reads and validates snapshots and control files
├── models.py      Typed data: Resource, Snapshot, Control, Finding, Change
├── evaluator.py   Snapshot + controls -> findings
├── drift.py       Baseline + current snapshot -> changes and affected controls
├── report.py      Renders results as text or JSON
└── controls/      Control definitions (YAML)
examples/          Synthetic snapshots for trying both commands
tests/             Mirrors the package, with synthetic snapshots
```

`evaluator`, `drift` and `report` are pure functions over `models`. Only `cli` and `loader` touch
the outside world, which keeps the core easy to test.

## Commands

Installing the package provides the `compliance-drift-auditor` command.

| Command                      | Result                                              |
| ---------------------------- | --------------------------------------------------- |
| `audit <snapshot>`           | Findings for one snapshot                           |
| `drift <baseline> <current>` | Changes between snapshots and the controls affected |

Both accept `--format text|json`. Reports go to stdout and errors to stderr.

| Exit code | Meaning                                         |
| --------- | ----------------------------------------------- |
| `0`       | No findings, or no drift                        |
| `1`       | Findings or drift detected                      |
| `2`       | Invalid input, usage error or unexpected error  |

Distinct codes let a pipeline tell a failed control from a failed run.

## Snapshot format

A snapshot is a list of resources, each with a unique `id`, a `type` and its `properties`:

```yaml
resources:
  - id: customer-data
    type: storage_bucket
    properties:
      encryption_at_rest: true
      public_access: false
```

Unknown fields, duplicate keys, duplicate IDs and empty snapshots are rejected, so a bad
export cannot look compliant.

## Drift rules

Drift matches resources by `id`. Any change counts, including an improvement, because the
snapshot no longer matches the approved baseline.

| Change                              | Affected controls                                 |
| ----------------------------------- | ------------------------------------------------- |
| Resource added or removed           | All controls for its type                         |
| Resource type changed               | All controls for the old or new type              |
| Property added, removed or changed  | Controls for its type that check that property    |

An affected control needs to be checked again; it has not necessarily failed. Changes that
affect no control are still reported.

## Controls as data

Each technical check is written once and mapped to every framework it supports:

```yaml
controls:
  - id: STORAGE-001
    title: Storage must be encrypted at rest
    severity: high
    resource_type: storage_bucket
    check:
      property: encryption_at_rest
      equals: true
    frameworks:
      iso_27001_2022: ["A.8.24"]
      nist_csf_2_0: ["PR.DS-01"]
      lgpd: ["Art. 46"]
```

- A missing property is a finding, not a pass: absent evidence cannot show compliance.
- Comparison is type-strict: `"true"` and `1` do not satisfy `true`.
- Resources whose type no control covers are not evaluated. `audit` lists them, but they do
  not change the exit code.
- A control applies to every resource of its type; checks cannot be conditional. Snapshots
  therefore list privileged accounts as their own type, `privileged_account`.
- Checks use a small, fixed set of operators. Control files never contain executable code.
- Files cite framework identifiers with original descriptions, not the standards' text.

## Security

- Runs offline and read-only: no cloud credentials, no network calls.
- Snapshots are untrusted input, parsed with safe loaders and validated before evaluation.
- Reports name the resource and property at fault, but never print property values.
  `Finding` and `Change` do not hold them.
- Text output escapes control characters, so snapshot content cannot forge report lines.

## Out of scope

Live cloud scanning, automatic remediation, a web interface and a database. Snapshots
come from other tools; this one only evaluates them.
