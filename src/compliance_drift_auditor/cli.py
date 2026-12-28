"""Command-line interface."""

import argparse
import io
import sys
from collections.abc import Sequence
from pathlib import Path

from compliance_drift_auditor.drift import detect_drift
from compliance_drift_auditor.evaluator import evaluate, not_evaluated
from compliance_drift_auditor.loader import LoaderError, load_controls, load_snapshot
from compliance_drift_auditor.report import (
    ReportFormat,
    escape_unprintable,
    render_audit,
    render_drift,
)

EXIT_OK = 0
EXIT_DETECTED = 1
EXIT_ERROR = 2


def main(argv: Sequence[str] | None = None) -> int:
    """Run a command and return its exit code. Usage errors exit with 2 through argparse."""
    args = _parser().parse_args(argv)
    if isinstance(sys.stdout, io.TextIOWrapper):
        # Some Windows consoles cannot encode every character a resource ID may contain.
        sys.stdout.reconfigure(errors="backslashreplace")
    report_format = ReportFormat(args.format)
    try:
        if args.command == "audit":
            return _audit(args.snapshot, report_format)
        return _drift(args.baseline, args.current, report_format)
    except LoaderError as error:
        return _fail(str(error))
    except Exception as error:
        # Python would exit with 1, which means "detected". The message could hold a value.
        return _fail(f"unexpected {type(error).__name__}")


def _audit(path: Path, report_format: ReportFormat) -> int:
    snapshot = load_snapshot(path)
    controls = load_controls()
    findings = evaluate(snapshot, controls)
    uncovered = not_evaluated(snapshot, controls)
    print(render_audit(findings, uncovered, len(snapshot.resources), report_format))
    return EXIT_DETECTED if findings else EXIT_OK


def _drift(baseline: Path, current: Path, report_format: ReportFormat) -> int:
    changes = detect_drift(load_snapshot(baseline), load_snapshot(current), load_controls())
    print(render_drift(changes, report_format))
    return EXIT_DETECTED if changes else EXIT_OK


def _fail(message: str) -> int:
    print(f"error: {escape_unprintable(message)}", file=sys.stderr)
    return EXIT_ERROR


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="compliance-drift-auditor",
        description="Audit infrastructure snapshots against compliance controls.",
        epilog="Exit codes: 0 nothing detected, 1 findings or drift detected, 2 error.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    audit = commands.add_parser("audit", help="check a snapshot against the controls")
    audit.add_argument("snapshot", type=Path, help="JSON or YAML snapshot")

    drift = commands.add_parser("drift", help="compare a snapshot with an approved baseline")
    drift.add_argument("baseline", type=Path, help="approved JSON or YAML snapshot")
    drift.add_argument("current", type=Path, help="JSON or YAML snapshot to compare")

    for command in (audit, drift):
        command.add_argument(
            "--format",
            choices=[str(option) for option in ReportFormat],
            default=str(ReportFormat.TEXT),
            help="report format (default: text)",
        )
    return parser
