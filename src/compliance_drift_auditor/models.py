"""Typed data shared by the loader and the evaluator."""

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
