"""Typed data shared by all modules."""

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum

type Scalar = str | int | float | bool


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Framework(StrEnum):
    ISO_27001_2022 = "iso_27001_2022"
    NIST_CSF_2_0 = "nist_csf_2_0"
    LGPD = "lgpd"


class FindingReason(StrEnum):
    MISSING_PROPERTY = "missing_property"
    UNEXPECTED_VALUE = "unexpected_value"


class ChangeType(StrEnum):
    RESOURCE_ADDED = "resource_added"
    RESOURCE_REMOVED = "resource_removed"
    RESOURCE_TYPE_CHANGED = "resource_type_changed"
    PROPERTY_ADDED = "property_added"
    PROPERTY_REMOVED = "property_removed"
    PROPERTY_CHANGED = "property_changed"


@dataclass(frozen=True, slots=True)
class Resource:
    id: str
    type: str
    properties: Mapping[str, object]


@dataclass(frozen=True, slots=True)
class Snapshot:
    resources: tuple[Resource, ...]


@dataclass(frozen=True, slots=True)
class Check:
    """Requires a resource property to equal an expected value."""

    property: str
    equals: Scalar


@dataclass(frozen=True, slots=True)
class Control:
    id: str
    title: str
    severity: Severity
    resource_type: str
    check: Check
    frameworks: Mapping[Framework, tuple[str, ...]]


@dataclass(frozen=True, slots=True)
class Finding:
    """A resource that does not meet a control.

    The actual value is left out on purpose, because it could be a secret.
    """

    control: Control
    resource_id: str
    reason: FindingReason


@dataclass(frozen=True, slots=True)
class Change:
    """A difference between two snapshots.

    Values are left out on purpose, because they could be secrets. An affected control
    needs to be checked again; it has not necessarily failed.
    """

    resource_id: str
    type: ChangeType
    affected_controls: tuple[Control, ...]
    property: str | None = None  # set only for property changes
