"""Renders results as text or JSON. Pure: returns text and never includes property values."""

import json
from collections import Counter
from collections.abc import Sequence
from enum import StrEnum

from compliance_drift_auditor.models import Change, Control, Finding, Framework, Resource

_FRAMEWORK_NAMES = {
    Framework.ISO_27001_2022: "ISO 27001:2022",
    Framework.NIST_CSF_2_0: "NIST CSF 2.0",
    Framework.LGPD: "LGPD",
}


class ReportFormat(StrEnum):
    TEXT = "text"
    JSON = "json"


def render_audit(
    findings: Sequence[Finding],
    not_evaluated: Sequence[Resource],
    resource_count: int,
    report_format: ReportFormat,
) -> str:
    if report_format is ReportFormat.JSON:
        return _json(
            {
                "command": "audit",
                "summary": {
                    "resources": resource_count,
                    "findings": len(findings),
                    "not_evaluated": len(not_evaluated),
                },
                "findings": [
                    {
                        "resource_id": finding.resource_id,
                        "property": finding.control.check.property,
                        "reason": finding.reason,
                        "control": _control_data(finding.control),
                    }
                    for finding in findings
                ],
                "not_evaluated": [
                    {"resource_id": resource.id, "resource_type": resource.type}
                    for resource in not_evaluated
                ],
            }
        )

    lines = [f"Findings: {len(findings)}" if findings else "No findings"]
    for finding in findings:
        control = finding.control
        lines += [
            "",
            f"[{control.severity.upper()}] {control.id}: {control.title}",
            f"  Resource:   {finding.resource_id}",
            f"  Property:   {control.check.property} ({_words(finding.reason)})",
            f"  Frameworks: {_framework_text(control)}",
        ]
    if not_evaluated:
        lines += [
            "",
            f"Not evaluated: {len(not_evaluated)} of {resource_count} resources "
            "(no control covers their type)",
        ]
        counts = Counter(resource.type for resource in not_evaluated)
        lines += [f"  {name}: {count}" for name, count in sorted(counts.items())]
    return _text(lines)


def render_drift(changes: Sequence[Change], report_format: ReportFormat) -> str:
    affected = {control.id for change in changes for control in change.affected_controls}
    if report_format is ReportFormat.JSON:
        return _json(
            {
                "command": "drift",
                "summary": {"changes": len(changes), "affected_controls": len(affected)},
                "changes": [
                    {
                        "resource_id": change.resource_id,
                        "type": change.type,
                        "property": change.property,
                        "affected_controls": [
                            _control_data(control) for control in change.affected_controls
                        ],
                    }
                    for change in changes
                ],
            }
        )

    if not changes:
        return "No drift"
    lines = [f"Changes: {len(changes)} (controls affected: {len(affected)})"]
    for change in changes:
        lines += ["", f"{_words(change.type).capitalize()}: {change.resource_id}"]
        if change.property is not None:
            lines.append(f"  Property: {change.property}")
        if not change.affected_controls:
            lines.append("  Affected controls: none")
        for control in change.affected_controls:
            lines.append(f"  Affected control: {control.id} ({_framework_text(control)})")
    return _text(lines)


def escape_unprintable(text: str) -> str:
    """Make control characters visible, so untrusted text cannot alter the output."""
    return "".join(
        char if char.isprintable() else char.encode("unicode_escape").decode("ascii")
        for char in text
    )


def _text(lines: list[str]) -> str:
    return "\n".join(escape_unprintable(line) for line in lines)


def _json(data: dict[str, object]) -> str:
    return json.dumps(data, indent=2)


def _control_data(control: Control) -> dict[str, object]:
    return {
        "id": control.id,
        "title": control.title,
        "severity": control.severity,
        "frameworks": control.frameworks,
    }


def _framework_text(control: Control) -> str:
    return "; ".join(
        f"{_FRAMEWORK_NAMES[framework]} {', '.join(references)}"
        for framework, references in control.frameworks.items()
    )


def _words(value: StrEnum) -> str:
    return value.replace("_", " ")
