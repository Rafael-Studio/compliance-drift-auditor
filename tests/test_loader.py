import json
import traceback
from collections.abc import Callable
from pathlib import Path

import pytest

from compliance_drift_auditor.loader import (
    FileFormatError,
    SchemaError,
    load_controls,
    load_snapshot,
)
from compliance_drift_auditor.models import Framework, Severity

type WriteFile = Callable[[str, str], Path]

VALID_YAML = """\
resources:
  - id: customer-data
    type: storage_bucket
    properties:
      encryption_at_rest: true
"""

VALID_CONTROL = """\
controls:
  - id: TEST-001
    title: Example
    severity: low
    resource_type: example
    check: {property: enabled, equals: true}
    frameworks: {lgpd: ["Art. 46"]}
"""


@pytest.fixture
def write_file(tmp_path: Path) -> WriteFile:
    def write(name: str, content: str) -> Path:
        path = tmp_path / name
        path.write_text(content, encoding="utf-8")
        return path

    return write


# Snapshots


def test_json_and_yaml_load_the_same_snapshot(write_file: WriteFile) -> None:
    resource = {
        "id": "customer-data",
        "type": "storage_bucket",
        "properties": {"encryption_at_rest": True},
    }
    from_json = load_snapshot(write_file("a.json", json.dumps({"resources": [resource]})))
    from_yaml = load_snapshot(write_file("a.yaml", VALID_YAML))

    assert from_json == from_yaml
    assert from_yaml.resources[0].id == "customer-data"
    assert from_yaml.resources[0].properties == {"encryption_at_rest": True}


def test_utf8_byte_order_mark_is_accepted(write_file: WriteFile) -> None:
    assert load_snapshot(write_file("a.yaml", "\ufeff" + VALID_YAML)).resources


@pytest.mark.parametrize(
    ("name", "content"),
    [
        pytest.param("a.yaml", "resources: [unclosed", id="malformed-yaml"),
        pytest.param("a.json", '{"resources": [', id="malformed-json"),
        pytest.param("a.yaml", "a: 1\n---\nb: 2\n", id="multiple-yaml-documents"),
        pytest.param("a.yaml", "a: !!python/object/apply:os.getcwd []", id="unsafe-yaml-tag"),
        pytest.param("a.yaml", 'a: !!int ""', id="empty-yaml-int"),
        pytest.param("a.yaml", "a: !!bool maybe", id="invalid-yaml-bool"),
        pytest.param("a.yaml", "a: !!timestamp never", id="invalid-yaml-timestamp"),
        pytest.param("a.yaml", "a: 2026-13-45", id="impossible-yaml-date"),
        pytest.param("a.json", '{"a": NaN}', id="json-nan"),
        pytest.param("a.yaml", "[" * 5000, id="deeply-nested-yaml"),
        pytest.param("a.txt", VALID_YAML, id="unsupported-file-type"),
    ],
)
def test_unparsable_files_are_rejected(write_file: WriteFile, name: str, content: str) -> None:
    with pytest.raises(FileFormatError):
        load_snapshot(write_file(name, content))


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("a.yaml", VALID_YAML.replace("true", "false") + "      encryption_at_rest: true\n"),
        ("a.json", '{"resources": [{"id": "a", "id": "b"}]}'),
    ],
)
def test_duplicate_keys_are_rejected(write_file: WriteFile, name: str, content: str) -> None:
    with pytest.raises(FileFormatError, match="duplicate key"):
        load_snapshot(write_file(name, content))


@pytest.mark.parametrize("value", ["&loop [*loop]", "&loop {again: *loop}"])
def test_self_referential_yaml_is_rejected(write_file: WriteFile, value: str) -> None:
    content = VALID_YAML + f"      nested: {value}\n"

    with pytest.raises(FileFormatError, match="refers to itself"):
        load_snapshot(write_file("a.yaml", content))


def test_shared_yaml_aliases_are_accepted(write_file: WriteFile) -> None:
    content = VALID_YAML + "      first: &shared [a]\n      second: [*shared, *shared]\n"

    (resource,) = load_snapshot(write_file("a.yaml", content)).resources

    assert resource.properties["second"] == [["a"], ["a"]]


def test_missing_and_non_utf8_files_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(FileFormatError, match="cannot read"):
        load_snapshot(tmp_path / "absent.yaml")

    binary = tmp_path / "binary.yaml"
    binary.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(FileFormatError, match="UTF-8"):
        load_snapshot(binary)


@pytest.mark.parametrize(
    ("content", "message"),
    [
        pytest.param("", "must be a mapping", id="empty-file"),
        pytest.param("[]", "must be a mapping", id="top-level-list"),
        pytest.param("{}", "missing resources", id="missing-resources"),
        pytest.param("resources: []", "non-empty list", id="empty-snapshot"),
        pytest.param("resources: {}", "non-empty list", id="resources-not-a-list"),
        pytest.param("resources: [text]", "must be a mapping", id="resource-not-a-mapping"),
        pytest.param(VALID_YAML + "extra: 1\n", "unknown field extra", id="unknown-field"),
        pytest.param(
            "resources: [{id: a, type: b}]", "missing properties", id="missing-properties"
        ),
        pytest.param(
            "resources: [{id: 1, type: b, properties: {}}]", r"\.id: must be", id="numeric-id"
        ),
        pytest.param(
            "resources: [{id: a, type: ' ', properties: {}}]", r"\.type: must be", id="blank-type"
        ),
        pytest.param(
            "resources: [{id: a, type: b, properties: {1: x}}]", "keys must be", id="numeric-key"
        ),
        pytest.param(
            "resources: [{id: a, type: b, properties: {}}, {id: a, type: c, properties: {}}]",
            "duplicated: a",
            id="duplicate-id",
        ),
    ],
)
def test_invalid_snapshot_schema_is_rejected(
    write_file: WriteFile, content: str, message: str
) -> None:
    with pytest.raises(SchemaError, match=message):
        load_snapshot(write_file("a.yaml", content))


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("a.yaml", "password: synthetic-value: broken"),
        ("a.yaml", "password: !!int synthetic-value"),
        ("a.json", '{"password": "synthetic-value" broken}'),
    ],
)
def test_parse_errors_do_not_expose_values(write_file: WriteFile, name: str, content: str) -> None:
    with pytest.raises(FileFormatError) as caught:
        load_snapshot(write_file(name, content))

    assert "synthetic-value" not in "".join(traceback.format_exception(caught.value, limit=0))


# Controls


def test_builtin_storage_control() -> None:
    control = next(control for control in load_controls() if control.id == "STORAGE-001")

    assert control.severity is Severity.HIGH
    assert control.resource_type == "storage_bucket"
    assert control.check.property == "encryption_at_rest"
    assert control.check.equals is True
    assert control.frameworks == {
        Framework.ISO_27001_2022: ("A.8.24",),
        Framework.NIST_CSF_2_0: ("PR.DS-01",),
        Framework.LGPD: ("Art. 46",),
    }


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ("severity: low", "severity: urgent", "must be one of low"),
        ("severity: low", "severity: [low]", "must be one of low"),
        ("equals: true", "equals: [true]", "must be text, a number or a boolean"),
        ("equals: true", "equals: null", "must be text, a number or a boolean"),
        ("equals: true", "matches: true", "missing equals"),
        ('{lgpd: ["Art. 46"]}', "{}", "must not be empty"),
        ('{lgpd: ["Art. 46"]}', "{lgpd: []}", "non-empty list"),
        ('{lgpd: ["Art. 46"]}', "{other: [x]}", "must be one of iso_27001_2022"),
    ],
)
def test_invalid_control_schema_is_rejected(
    write_file: WriteFile, old: str, new: str, message: str
) -> None:
    assert old in VALID_CONTROL
    path = write_file("a.yaml", VALID_CONTROL.replace(old, new))

    with pytest.raises(SchemaError, match=message):
        load_controls(path.parent)


def test_control_ids_are_unique_across_files(write_file: WriteFile) -> None:
    write_file("a.yaml", VALID_CONTROL)
    directory = write_file("b.yaml", VALID_CONTROL).parent

    with pytest.raises(SchemaError, match="duplicated: TEST-001"):
        load_controls(directory)


def test_control_directory_must_exist_and_have_controls(tmp_path: Path) -> None:
    with pytest.raises(SchemaError, match="no control files"):
        load_controls(tmp_path)
    with pytest.raises(FileFormatError, match="cannot read directory"):
        load_controls(tmp_path / "absent")
