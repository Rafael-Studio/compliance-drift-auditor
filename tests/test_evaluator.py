import pytest

from compliance_drift_auditor.evaluator import evaluate
from compliance_drift_auditor.loader import load_controls
from compliance_drift_auditor.models import (
    Control,
    FindingReason,
    Resource,
    Snapshot,
)


@pytest.fixture
def storage_001() -> Control:
    return next(control for control in load_controls() if control.id == "STORAGE-001")


def bucket(properties: dict[str, object], resource_id: str = "customer-data") -> Resource:
    return Resource(id=resource_id, type="storage_bucket", properties=properties)


def test_encrypted_storage_passes(storage_001: Control) -> None:
    snapshot = Snapshot(resources=(bucket({"encryption_at_rest": True}),))

    assert evaluate(snapshot, [storage_001]) == ()


def test_unencrypted_storage_fails(storage_001: Control) -> None:
    snapshot = Snapshot(resources=(bucket({"encryption_at_rest": False}),))

    (finding,) = evaluate(snapshot, [storage_001])

    assert finding.control is storage_001
    assert finding.resource_id == "customer-data"
    assert finding.reason is FindingReason.UNEXPECTED_VALUE


def test_missing_property_fails_closed(storage_001: Control) -> None:
    snapshot = Snapshot(resources=(bucket({"public_access": False}),))

    (finding,) = evaluate(snapshot, [storage_001])

    assert finding.reason is FindingReason.MISSING_PROPERTY


@pytest.mark.parametrize("value", ["true", 1, 1.0, None, [True]])
def test_lookalike_values_do_not_pass(storage_001: Control, value: object) -> None:
    snapshot = Snapshot(resources=(bucket({"encryption_at_rest": value}),))

    (finding,) = evaluate(snapshot, [storage_001])

    assert finding.reason is FindingReason.UNEXPECTED_VALUE


def test_other_resource_types_are_ignored(storage_001: Control) -> None:
    server = Resource(id="web", type="virtual_machine", properties={})

    assert evaluate(Snapshot(resources=(server,)), [storage_001]) == ()


def test_only_failing_resources_are_reported_in_order(storage_001: Control) -> None:
    snapshot = Snapshot(
        resources=(
            bucket({}, "first"),
            bucket({"encryption_at_rest": True}, "second"),
            bucket({"encryption_at_rest": False}, "third"),
        )
    )

    # A generator checks that controls are applied to every resource, not just the first.
    findings = evaluate(snapshot, (control for control in [storage_001]))

    assert [finding.resource_id for finding in findings] == ["first", "third"]


def test_finding_does_not_expose_the_actual_value(storage_001: Control) -> None:
    snapshot = Snapshot(resources=(bucket({"encryption_at_rest": "synthetic-value"}),))

    assert "synthetic-value" not in repr(evaluate(snapshot, [storage_001]))
