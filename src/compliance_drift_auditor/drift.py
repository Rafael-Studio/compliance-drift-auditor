"""Compares two snapshots. Pure: no file access or output."""

import math
from collections.abc import Iterable, Iterator

from compliance_drift_auditor.models import Change, ChangeType, Control, Resource, Snapshot


def detect_drift(
    baseline: Snapshot, current: Snapshot, controls: Iterable[Control]
) -> tuple[Change, ...]:
    """Return every change from the baseline, ordered by resource ID and property."""
    controls = tuple(controls)
    before = {resource.id: resource for resource in baseline.resources}
    after = {resource.id: resource for resource in current.resources}

    changes: list[Change] = []
    for resource_id in sorted(before.keys() | after.keys()):
        old, new = before.get(resource_id), after.get(resource_id)
        if old is None:
            changes.append(_resource_change(ChangeType.RESOURCE_ADDED, (new,), controls))
        elif new is None:
            changes.append(_resource_change(ChangeType.RESOURCE_REMOVED, (old,), controls))
        else:
            if old.type != new.type:
                changes.append(
                    _resource_change(ChangeType.RESOURCE_TYPE_CHANGED, (old, new), controls)
                )
            changes.extend(_property_changes(old, new, controls))
    return tuple(changes)


def _resource_change(
    change_type: ChangeType, versions: tuple[Resource, ...], controls: tuple[Control, ...]
) -> Change:
    types = {resource.type for resource in versions}
    return Change(
        resource_id=versions[0].id,
        type=change_type,
        affected_controls=tuple(control for control in controls if control.resource_type in types),
    )


def _property_changes(
    old: Resource, new: Resource, controls: tuple[Control, ...]
) -> Iterator[Change]:
    for name in sorted(old.properties.keys() | new.properties.keys()):
        if name not in old.properties:
            change_type = ChangeType.PROPERTY_ADDED
        elif name not in new.properties:
            change_type = ChangeType.PROPERTY_REMOVED
        elif not _same_value(old.properties[name], new.properties[name]):
            change_type = ChangeType.PROPERTY_CHANGED
        else:
            continue
        yield Change(
            resource_id=old.id,
            type=change_type,
            property=name,
            affected_controls=tuple(
                control
                for control in controls
                if control.resource_type in {old.type, new.type} and control.check.property == name
            ),
        )


def _same_value(old: object, new: object) -> bool:
    """Compare nested values strictly by type, because Python treats 1 == True.

    Each pair is compared once. YAML aliases can reuse a value many times, and comparing
    every use would let a small file take exponential time.
    """
    pending = [(old, new)]
    compared: set[tuple[int, int]] = set()
    while pending:
        a, b = pending.pop()
        if (id(a), id(b)) in compared:
            continue
        compared.add((id(a), id(b)))
        if type(a) is not type(b):
            return False
        if isinstance(a, dict):
            if _typed(a) != _typed(b):
                return False
            pending.extend((a[key], b[key]) for key in a)
        elif isinstance(a, list | tuple):
            if len(a) != len(b):
                return False
            pending.extend(zip(a, b, strict=True))
        elif isinstance(a, set):
            if _typed(a) != _typed(b):
                return False
        elif a != b and not _both_nan(a, b):
            return False
    return True


def _typed(items: Iterable[object]) -> set[tuple[type, object]]:
    return {(type(item), item) for item in items}


def _both_nan(a: object, b: object) -> bool:
    return isinstance(a, float) and isinstance(b, float) and math.isnan(a) and math.isnan(b)
