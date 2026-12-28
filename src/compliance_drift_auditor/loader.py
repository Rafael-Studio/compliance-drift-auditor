"""Loads and strictly validates snapshots and control files.

Files are untrusted input. Error messages say where a problem is, but never quote
values, because they could be secrets.
"""

import json
from collections.abc import Iterable
from enum import StrEnum
from pathlib import Path

import yaml

from compliance_drift_auditor.models import (
    Check,
    Control,
    Framework,
    Resource,
    Scalar,
    Severity,
    Snapshot,
)

BUILTIN_CONTROLS_DIR = Path(__file__).parent / "controls"

_JSON_SUFFIXES = frozenset({".json"})
_YAML_SUFFIXES = frozenset({".yaml", ".yml"})


class LoaderError(Exception):
    """Base class for all invalid input."""


class FileFormatError(LoaderError):
    """The file cannot be read or parsed."""


class SchemaError(LoaderError):
    """The file was parsed, but its content does not match the schema."""


def load_snapshot(path: Path) -> Snapshot:
    """Load a JSON or YAML snapshot."""
    document = _mapping(_parse_file(path), str(path), {"resources"})
    items = _non_empty_list(document["resources"], f"{path}: resources")
    resources = tuple(
        _resource(item, f"{path}: resources[{index}]") for index, item in enumerate(items)
    )
    _require_unique((resource.id for resource in resources), f"{path}: resource id")
    return Snapshot(resources=resources)


def load_controls(directory: Path = BUILTIN_CONTROLS_DIR) -> tuple[Control, ...]:
    """Load every control file in a directory, in file name order."""
    try:
        paths = sorted(
            path for path in directory.iterdir() if path.suffix.lower() in _YAML_SUFFIXES
        )
    except OSError as error:
        raise FileFormatError(f"{directory}: cannot read directory") from error
    if not paths:
        raise SchemaError(f"{directory}: no control files found")

    controls: list[Control] = []
    for path in paths:
        document = _mapping(_parse_file(path), str(path), {"controls"})
        items = _non_empty_list(document["controls"], f"{path}: controls")
        controls.extend(
            _control(item, f"{path}: controls[{index}]") for index, item in enumerate(items)
        )
    _require_unique((control.id for control in controls), f"{directory}: control id")
    return tuple(controls)


# Parsing


def _parse_file(path: Path) -> object:
    suffix = path.suffix.lower()
    if suffix not in _JSON_SUFFIXES | _YAML_SUFFIXES:
        raise FileFormatError(f"{path}: unsupported file type, use .json, .yaml or .yml")
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as error:
        raise FileFormatError(f"{path}: cannot read file") from error
    except UnicodeDecodeError:
        raise FileFormatError(f"{path}: file is not valid UTF-8") from None

    # Parser errors can quote file content, so "from None" keeps them out of tracebacks.
    try:
        return _parse_json(text) if suffix in _JSON_SUFFIXES else _parse_yaml(text)
    except _DuplicateKeyError:
        raise FileFormatError(f"{path}: duplicate key in a mapping") from None
    except _SelfReferenceError:
        raise FileFormatError(f"{path}: contains a value that refers to itself") from None
    except json.JSONDecodeError as error:
        raise FileFormatError(f"{path}: malformed JSON at line {error.lineno}") from None
    except yaml.YAMLError as error:
        mark = getattr(error, "problem_mark", None)
        location = f" at line {mark.line + 1}" if mark else ""
        raise FileFormatError(f"{path}: malformed YAML{location}") from None
    except (ValueError, LookupError, AttributeError):
        # PyYAML leaks these for values that do not fit their tag, such as `!!int ""`.
        raise FileFormatError(f"{path}: contains an invalid value") from None
    except RecursionError:
        raise FileFormatError(f"{path}: nested too deeply") from None


class _DuplicateKeyError(Exception):
    """A mapping repeats a key, which parsers would otherwise silently accept."""


class _SelfReferenceError(Exception):
    """A YAML alias makes a value contain itself."""


def _parse_json(text: str) -> object:
    return json.loads(text, object_pairs_hook=_unique_pairs, parse_constant=_reject_constant)


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise _DuplicateKeyError
    return result


def _reject_constant(_name: str) -> None:
    raise ValueError("NaN and Infinity are not valid JSON")


def _parse_yaml(text: str) -> object:
    _check_yaml_structure(yaml.compose(text, Loader=yaml.SafeLoader))
    return yaml.safe_load(text)


def _check_yaml_structure(root: yaml.Node | None) -> None:
    """Reject duplicate keys and values that contain themselves through an alias."""
    pending = [(root, False)]
    open_nodes: set[int] = set()  # the current node and its ancestors
    checked: set[int] = set()
    while pending:
        node, children_done = pending.pop()
        if children_done:
            open_nodes.remove(id(node))
            checked.add(id(node))
            continue
        if id(node) in open_nodes:
            raise _SelfReferenceError
        if id(node) in checked:
            continue
        open_nodes.add(id(node))
        pending.append((node, True))
        if isinstance(node, yaml.SequenceNode):
            pending.extend((child, False) for child in node.value)
        elif isinstance(node, yaml.MappingNode):
            keys = [(key.tag, key.value) for key, _ in node.value if _is_scalar_node(key)]
            if len(keys) != len(set(keys)):
                raise _DuplicateKeyError
            pending.extend((child, False) for pair in node.value for child in pair)


def _is_scalar_node(node: yaml.Node) -> bool:
    return isinstance(node, yaml.ScalarNode)


# Schema


def _resource(data: object, where: str) -> Resource:
    fields = _mapping(data, where, {"id", "type", "properties"})
    return Resource(
        id=_text(fields["id"], f"{where}.id"),
        type=_text(fields["type"], f"{where}.type"),
        properties=_string_keyed(fields["properties"], f"{where}.properties"),
    )


def _control(data: object, where: str) -> Control:
    fields = _mapping(
        data, where, {"id", "title", "severity", "resource_type", "check", "frameworks"}
    )
    check = _mapping(fields["check"], f"{where}.check", {"property", "equals"})
    return Control(
        id=_text(fields["id"], f"{where}.id"),
        title=_text(fields["title"], f"{where}.title"),
        severity=_choice(Severity, fields["severity"], f"{where}.severity"),
        resource_type=_text(fields["resource_type"], f"{where}.resource_type"),
        check=Check(
            property=_text(check["property"], f"{where}.check.property"),
            equals=_scalar(check["equals"], f"{where}.check.equals"),
        ),
        frameworks=_frameworks(fields["frameworks"], f"{where}.frameworks"),
    )


def _frameworks(data: object, where: str) -> dict[Framework, tuple[str, ...]]:
    mapping = _string_keyed(data, where)
    if not mapping:
        raise SchemaError(f"{where}: must not be empty")
    return {
        _choice(Framework, name, where): tuple(
            _text(reference, f"{where}.{name}")
            for reference in _non_empty_list(references, f"{where}.{name}")
        )
        for name, references in mapping.items()
    }


def _string_keyed(data: object, where: str) -> dict[str, object]:
    if not isinstance(data, dict):
        raise SchemaError(f"{where}: must be a mapping")
    if not all(isinstance(key, str) for key in data):
        raise SchemaError(f"{where}: keys must be text")
    return data


def _mapping(data: object, where: str, fields: set[str]) -> dict[str, object]:
    """Require a mapping with exactly the given fields."""
    mapping = _string_keyed(data, where)
    if missing := fields - mapping.keys():
        raise SchemaError(f"{where}: missing {', '.join(sorted(missing))}")
    if unknown := mapping.keys() - fields:
        raise SchemaError(f"{where}: unknown field {', '.join(sorted(unknown))}")
    return mapping


def _non_empty_list(data: object, where: str) -> list[object]:
    if not isinstance(data, list) or not data:
        raise SchemaError(f"{where}: must be a non-empty list")
    return data


def _text(data: object, where: str) -> str:
    if not isinstance(data, str) or not data.strip():
        raise SchemaError(f"{where}: must be non-empty text")
    return data


def _scalar(data: object, where: str) -> Scalar:
    if not isinstance(data, str | int | float | bool):
        raise SchemaError(f"{where}: must be text, a number or a boolean")
    return data


def _choice[E: StrEnum](options: type[E], data: object, where: str) -> E:
    try:
        return options(data)
    except ValueError:
        raise SchemaError(f"{where}: must be one of {', '.join(options)}") from None


def _require_unique(ids: Iterable[str], where: str) -> None:
    seen: set[str] = set()
    for value in ids:
        if value in seen:
            raise SchemaError(f"{where} is duplicated: {value}")
        seen.add(value)
