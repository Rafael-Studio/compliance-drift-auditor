import io
import json
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from compliance_drift_auditor import cli
from compliance_drift_auditor.cli import main

type WriteSnapshot = Callable[..., str]

SECRET = "synthetic-secret-value"  # noqa: S105 - fake value that reports must never show


@pytest.fixture
def write_snapshot(tmp_path: Path) -> WriteSnapshot:
    def write(name: str, resource_type: str = "storage_bucket", **properties: object) -> str:
        resource = {"id": "customer-data", "type": resource_type, "properties": properties}
        path = tmp_path / name
        path.write_text(json.dumps({"resources": [resource]}), encoding="utf-8")
        return str(path)

    return write


def test_audit_exit_codes(
    write_snapshot: WriteSnapshot, capsys: pytest.CaptureFixture[str]
) -> None:
    good = write_snapshot("good.json", encryption_at_rest=True, public_access=False)
    bad = write_snapshot("bad.json", encryption_at_rest=False, public_access=False)

    assert main(["audit", good]) == 0
    assert capsys.readouterr().out == "No findings\n"

    assert main(["audit", bad]) == 1
    assert "STORAGE-001" in capsys.readouterr().out


def test_audit_reports_resources_that_no_control_covers(
    write_snapshot: WriteSnapshot, capsys: pytest.CaptureFixture[str]
) -> None:
    path = write_snapshot("typo.json", resource_type="storage_buckets")

    assert main(["audit", path]) == 0
    assert "Not evaluated: 1 of 1 resources" in capsys.readouterr().out


def test_drift_exit_codes(
    write_snapshot: WriteSnapshot, capsys: pytest.CaptureFixture[str]
) -> None:
    baseline = write_snapshot("baseline.json", encryption_at_rest=False)
    improved = write_snapshot("current.json", encryption_at_rest=True)

    assert main(["drift", baseline, baseline]) == 0
    assert capsys.readouterr().out == "No drift\n"

    assert main(["drift", baseline, improved]) == 1
    assert "STORAGE-001" in capsys.readouterr().out


def test_json_format(write_snapshot: WriteSnapshot, capsys: pytest.CaptureFixture[str]) -> None:
    good = write_snapshot("good.json", encryption_at_rest=True, public_access=False)
    bad = write_snapshot("bad.json", encryption_at_rest=False, public_access=False)

    assert main(["audit", bad, "--format", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["summary"]["findings"] == 1

    assert main(["drift", good, bad, "--format", "json"]) == 1
    assert json.loads(capsys.readouterr().out)["summary"]["changes"] == 1


def test_invalid_input_exits_with_2(
    write_snapshot: WriteSnapshot, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    good = write_snapshot("good.json", encryption_at_rest=True)
    malformed = tmp_path / "malformed.yaml"
    malformed.write_text(f"password: {SECRET}: broken", encoding="utf-8")

    for argv in (
        ["audit", str(tmp_path / "absent.json")],
        ["audit", str(malformed)],
        ["drift", good, str(malformed)],
        ["drift", str(malformed), good],
    ):
        assert main(argv) == 2
        captured = capsys.readouterr()
        assert captured.out == ""
        assert captured.err.startswith("error: ")
        assert SECRET not in captured.err


@pytest.mark.parametrize(
    "argv", [[], ["unknown"], ["audit"], ["drift", "one.json"], ["audit", "a", "--format", "xml"]]
)
def test_usage_errors_exit_with_2(argv: list[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        main(argv)

    assert caught.value.code == 2


def test_unexpected_errors_exit_with_2_without_details(
    write_snapshot: WriteSnapshot,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    def crash(*_args: object) -> None:
        raise RuntimeError(SECRET)

    monkeypatch.setattr(cli, "evaluate", crash)

    assert main(["audit", write_snapshot("a.json")]) == 2
    assert capsys.readouterr().err == "error: unexpected RuntimeError\n"


@pytest.mark.parametrize("report_format", ["text", "json"])
def test_property_values_never_appear_in_reports(
    write_snapshot: WriteSnapshot, capsys: pytest.CaptureFixture[str], report_format: str
) -> None:
    old = write_snapshot(
        "old.json", encryption_at_rest=f"{SECRET}-1", password=f"{SECRET}-2", removed=SECRET
    )
    new = write_snapshot(
        "new.json", encryption_at_rest=f"{SECRET}-3", password=[{"key": SECRET}], added=SECRET
    )
    uncovered = write_snapshot("uncovered.json", resource_type="server", password=SECRET)

    outputs = []
    for argv in (["audit", old], ["audit", uncovered], ["drift", old, new]):
        main([*argv, "--format", report_format])
        captured = capsys.readouterr()
        assert SECRET not in captured.out + captured.err
        outputs.append(captured.out)

    # The reports are not merely empty: they name what is at fault.
    assert "encryption_at_rest" in outputs[0]
    assert "server" in outputs[1]
    assert all(name in outputs[2] for name in ("password", "added", "removed"))


def test_unencodable_characters_do_not_crash_the_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "a.json"
    path.write_text(
        '{"resources": [{"id": "\u6f22", "type": "storage_bucket", "properties": {}}]}',
        encoding="utf-8",
    )
    buffer = io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(buffer, encoding="cp1252"))

    assert main(["audit", str(path)]) == 1
    sys.stdout.flush()
    assert b"\\u6f22" in buffer.getvalue()
