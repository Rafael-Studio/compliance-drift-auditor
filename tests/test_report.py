import json

from compliance_drift_auditor.models import (
    Change,
    ChangeType,
    Check,
    Control,
    Finding,
    FindingReason,
    Framework,
    Resource,
    Severity,
)
from compliance_drift_auditor.report import ReportFormat, render_audit, render_drift

CONTROL = Control(
    id="TEST-001",
    title="Example title",
    severity=Severity.HIGH,
    resource_type="bucket",
    check=Check(property="encrypted", equals=True),
    frameworks={Framework.ISO_27001_2022: ("A.8.24",), Framework.LGPD: ("Art. 46",)},
)
CONTROL_JSON = {
    "id": "TEST-001",
    "title": "Example title",
    "severity": "high",
    "frameworks": {"iso_27001_2022": ["A.8.24"], "lgpd": ["Art. 46"]},
}
FINDING = Finding(control=CONTROL, resource_id="data", reason=FindingReason.MISSING_PROPERTY)
UNCOVERED = Resource(id="web", type="server", properties={"password": "synthetic-secret"})
CHANGES = (
    Change("data", ChangeType.PROPERTY_CHANGED, (CONTROL,), "encrypted"),
    Change("web", ChangeType.RESOURCE_ADDED, ()),
)


def test_audit_text() -> None:
    assert render_audit([FINDING], [UNCOVERED], 2, ReportFormat.TEXT) == (
        "Findings: 1\n"
        "\n"
        "[HIGH] TEST-001: Example title\n"
        "  Resource:   data\n"
        "  Property:   encrypted (missing property)\n"
        "  Frameworks: ISO 27001:2022 A.8.24; LGPD Art. 46\n"
        "\n"
        "Not evaluated: 1 of 2 resources (no control covers their type)\n"
        "  server: 1"
    )


def test_audit_json() -> None:
    assert json.loads(render_audit([FINDING], [UNCOVERED], 2, ReportFormat.JSON)) == {
        "command": "audit",
        "summary": {"resources": 2, "findings": 1, "not_evaluated": 1},
        "findings": [
            {
                "resource_id": "data",
                "property": "encrypted",
                "reason": "missing_property",
                "control": CONTROL_JSON,
            }
        ],
        "not_evaluated": [{"resource_id": "web", "resource_type": "server"}],
    }


def test_audit_without_findings_does_not_claim_compliance() -> None:
    assert render_audit([], [], 1, ReportFormat.TEXT) == "No findings"


def test_drift_text() -> None:
    assert render_drift(CHANGES, ReportFormat.TEXT) == (
        "Changes: 2 (controls affected: 1)\n"
        "\n"
        "Property changed: data\n"
        "  Property: encrypted\n"
        "  Affected control: TEST-001 (ISO 27001:2022 A.8.24; LGPD Art. 46)\n"
        "\n"
        "Resource added: web\n"
        "  Affected controls: none"
    )


def test_drift_json() -> None:
    assert json.loads(render_drift(CHANGES, ReportFormat.JSON)) == {
        "command": "drift",
        "summary": {"changes": 2, "affected_controls": 1},
        "changes": [
            {
                "resource_id": "data",
                "type": "property_changed",
                "property": "encrypted",
                "affected_controls": [CONTROL_JSON],
            },
            {
                "resource_id": "web",
                "type": "resource_added",
                "property": None,
                "affected_controls": [],
            },
        ],
    }


def test_no_drift() -> None:
    assert render_drift([], ReportFormat.TEXT) == "No drift"
    assert json.loads(render_drift([], ReportFormat.JSON))["changes"] == []


def test_control_characters_are_escaped_in_text() -> None:
    change = Change("a\nNo drift\x1b[2J\u202e", ChangeType.PROPERTY_ADDED, (), "b\rc")

    report = render_drift([change], ReportFormat.TEXT)

    assert r"a\nNo drift\x1b[2J\u202e" in report
    assert r"b\rc" in report
    assert len(report.splitlines()) == 5
