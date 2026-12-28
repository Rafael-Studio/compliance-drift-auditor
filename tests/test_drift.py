from datetime import date

import pytest

from compliance_drift_auditor.drift import detect_drift
from compliance_drift_auditor.models import (
    Change,
    ChangeType,
    Check,
    Control,
    Framework,
    Resource,
    Severity,
    Snapshot,
)


def control(control_id: str, resource_type: str, property_name: str) -> Control:
    return Control(
        id=control_id,
        title="Example",
        severity=Severity.LOW,
        resource_type=resource_type,
        check=Check(property=property_name, equals=True),
        frameworks={Framework.LGPD: ("Art. 46",)},
    )


BUCKET_ENCRYPTED = control("BUCKET-1", "bucket", "encrypted")
BUCKET_PRIVATE = control("BUCKET-2", "bucket", "private")
SERVER_ENCRYPTED = control("SERVER-1", "server", "encrypted")
CONTROLS = (BUCKET_ENCRYPTED, BUCKET_PRIVATE, SERVER_ENCRYPTED)


def snapshot(*resources: Resource) -> Snapshot:
    return Snapshot(resources=resources)


def bucket(resource_id: str = "data", **properties: object) -> Resource:
    return Resource(id=resource_id, type="bucket", properties=properties)


def drift(old: Resource, new: Resource) -> tuple[Change, ...]:
    return detect_drift(snapshot(old), snapshot(new), CONTROLS)


def test_identical_snapshots_have_no_drift_in_any_order() -> None:
    first, second = bucket("a", encrypted=True), bucket("b", tags=["x"])

    assert detect_drift(snapshot(first, second), snapshot(second, first), CONTROLS) == ()


def test_added_and_removed_resources_affect_all_controls_for_their_type() -> None:
    changes = detect_drift(snapshot(bucket("old")), snapshot(bucket("new")), CONTROLS)

    bucket_controls = (BUCKET_ENCRYPTED, BUCKET_PRIVATE)
    assert changes == (
        Change("new", ChangeType.RESOURCE_ADDED, bucket_controls),
        Change("old", ChangeType.RESOURCE_REMOVED, bucket_controls),
    )


@pytest.mark.parametrize(
    ("old", "new", "change_type"),
    [
        (bucket(), bucket(encrypted=True), ChangeType.PROPERTY_ADDED),
        (bucket(encrypted=True), bucket(), ChangeType.PROPERTY_REMOVED),
        (bucket(encrypted=True), bucket(encrypted=False), ChangeType.PROPERTY_CHANGED),
        (bucket(encrypted=False), bucket(encrypted=True), ChangeType.PROPERTY_CHANGED),
    ],
)
def test_property_changes_affect_only_controls_that_check_them(
    old: Resource, new: Resource, change_type: ChangeType
) -> None:
    assert drift(old, new) == (Change("data", change_type, (BUCKET_ENCRYPTED,), "encrypted"),)


def test_changes_that_affect_no_control_are_still_reported() -> None:
    assert drift(bucket(owner="a"), bucket(owner="b")) == (
        Change("data", ChangeType.PROPERTY_CHANGED, (), "owner"),
    )


def test_type_change_affects_controls_for_both_types() -> None:
    old = bucket(encrypted=True)
    new = Resource(id="data", type="server", properties={"encrypted": False})

    assert drift(old, new) == (
        Change("data", ChangeType.RESOURCE_TYPE_CHANGED, CONTROLS),
        Change(
            "data", ChangeType.PROPERTY_CHANGED, (BUCKET_ENCRYPTED, SERVER_ENCRYPTED), "encrypted"
        ),
    )


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (True, 1),
        (1, 1.0),
        ("1", 1),
        (None, False),
        ([True], [1]),
        ({"a": {"b": True}}, {"a": {"b": 1}}),
        ({1: "x"}, {True: "x"}),
        ({1}, {True}),
        ([1, 2], [2, 1]),
        ([1], [1, 2]),
        ({"a": 1}, {"b": 1}),
        (date(2026, 1, 1), date(2026, 1, 2)),
    ],
)
def test_different_values_are_drift(old: object, new: object) -> None:
    (change,) = drift(bucket(value=old), bucket(value=new))

    assert change.type is ChangeType.PROPERTY_CHANGED


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ({"a": 1, "b": [None, {"c": 2.5}]}, {"b": [None, {"c": 2.5}], "a": 1}),
        (float("nan"), float("nan")),
        ({1, 2}, {2, 1}),
    ],
)
def test_equal_values_are_not_drift(old: object, new: object) -> None:
    assert drift(bucket(value=old), bucket(value=new)) == ()


def test_heavily_shared_values_are_compared_quickly() -> None:
    def nested() -> object:
        value: object = ["x"]
        for _ in range(100):  # 2**100 comparisons if every use were followed
            value = [value, value]
        return value

    assert drift(bucket(value=nested()), bucket(value=nested())) == ()
