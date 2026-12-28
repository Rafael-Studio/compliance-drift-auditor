import json
from pathlib import Path

import pytest

from compliance_drift_auditor.cli import main

EXAMPLES = Path(__file__).parent.parent / "examples"
BASELINE = str(EXAMPLES / "baseline.yaml")
DRIFTED = str(EXAMPLES / "drifted.yaml")


def run(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, dict]:
    exit_code = main([*argv, "--format", "json"])
    return exit_code, json.loads(capsys.readouterr().out)


def test_baseline_is_fully_evaluated_without_findings(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code, report = run(capsys, "audit", BASELINE)

    assert exit_code == 0
    assert report["summary"] == {"resources": 6, "findings": 0, "not_evaluated": 0}


def test_drifted_audit_findings(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code, report = run(capsys, "audit", DRIFTED)

    assert exit_code == 1
    assert {
        (finding["resource_id"], finding["control"]["id"], finding["reason"])
        for finding in report["findings"]
    } == {
        ("customer-documents", "STORAGE-002", "unexpected_value"),
        ("audit-logs", "STORAGE-001", "missing_property"),
        ("customer-db", "DB-002", "unexpected_value"),
        ("cloud-admin", "IAM-001", "unexpected_value"),
    }


def test_baseline_has_no_drift_from_itself(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code, report = run(capsys, "drift", BASELINE, BASELINE)

    assert exit_code == 0
    assert report["changes"] == []


def test_drifted_changes(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code, report = run(capsys, "drift", BASELINE, DRIFTED)

    assert exit_code == 1
    assert {
        change["resource_id"]: (
            change["type"],
            change["property"],
            [control["id"] for control in change["affected_controls"]],
        )
        for change in report["changes"]
    } == {
        "analytics-db": ("property_changed", "owner", []),
        "audit-logs": ("property_removed", "encryption_at_rest", ["STORAGE-001"]),
        "cloud-admin": ("property_changed", "mfa_enabled", ["IAM-001"]),
        "customer-db": ("property_changed", "automated_backups", ["DB-002"]),
        "customer-documents": ("property_changed", "public_access", ["STORAGE-002"]),
        "legacy-exports": ("resource_removed", None, ["STORAGE-001", "STORAGE-002"]),
        "marketing-assets": ("resource_added", None, ["STORAGE-001", "STORAGE-002"]),
    }
    assert report["summary"] == {"changes": 7, "affected_controls": 4}
