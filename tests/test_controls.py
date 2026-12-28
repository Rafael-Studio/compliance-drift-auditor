"""Every built-in control needs an entry in CASES, so a new one cannot go untested."""

import pytest

from compliance_drift_auditor.evaluator import evaluate
from compliance_drift_auditor.loader import load_controls
from compliance_drift_auditor.models import FindingReason, Framework, Resource, Snapshot

# Control ID: (resource type, property, passing value, failing value)
CASES: dict[str, tuple[str, str, object, object]] = {
    "STORAGE-001": ("storage_bucket", "encryption_at_rest", True, False),
    "STORAGE-002": ("storage_bucket", "public_access", False, True),
    "DB-001": ("database", "encryption_at_rest", True, False),
    "DB-002": ("database", "automated_backups", True, False),
    "IAM-001": ("privileged_account", "mfa_enabled", True, False),
}


def reasons(control_id: str, properties: dict[str, object]) -> list[FindingReason]:
    control = next(control for control in load_controls() if control.id == control_id)
    resource = Resource(id="example", type=CASES[control_id][0], properties=properties)
    return [finding.reason for finding in evaluate(Snapshot(resources=(resource,)), [control])]


def test_every_builtin_control_has_a_case() -> None:
    assert {control.id for control in load_controls()} == set(CASES)


def test_every_builtin_control_maps_to_all_frameworks() -> None:
    for control in load_controls():
        assert set(control.frameworks) == set(Framework), control.id


@pytest.mark.parametrize("control_id", CASES)
def test_builtin_control_passes_fails_and_fails_closed(control_id: str) -> None:
    _, name, passing, failing = CASES[control_id]

    # Checking the wrong resource type would also give no findings; the next two
    # assertions rule that out.
    assert reasons(control_id, {name: passing}) == []
    assert reasons(control_id, {name: failing}) == [FindingReason.UNEXPECTED_VALUE]
    assert reasons(control_id, {}) == [FindingReason.MISSING_PROPERTY]
