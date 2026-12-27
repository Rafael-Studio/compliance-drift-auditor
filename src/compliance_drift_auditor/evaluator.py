"""Evaluates a snapshot against controls. Pure: no file access or output."""

from collections.abc import Iterable

from compliance_drift_auditor.models import (
    Check,
    Control,
    Finding,
    FindingReason,
    Resource,
    Snapshot,
)


def evaluate(snapshot: Snapshot, controls: Iterable[Control]) -> tuple[Finding, ...]:
    """Return a finding for each control that a matching resource does not meet.

    Resources whose type no control covers produce no findings.
    """
    controls = tuple(controls)
    return tuple(
        Finding(control=control, resource_id=resource.id, reason=reason)
        for resource in snapshot.resources
        for control in controls
        if control.resource_type == resource.type
        and (reason := _failure_reason(resource, control.check)) is not None
    )


def _failure_reason(resource: Resource, check: Check) -> FindingReason | None:
    if check.property not in resource.properties:
        return FindingReason.MISSING_PROPERTY
    actual = resource.properties[check.property]
    # Python treats 1 == True, so compare types as well.
    if type(actual) is not type(check.equals) or actual != check.equals:
        return FindingReason.UNEXPECTED_VALUE
    return None
