"""Run pytest programmatically and emit a structured JSON test report."""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import TypedDict

import pytest


class TestCaseEntry(TypedDict, total=False):
    """Serializable representation of an individual pytest test outcome."""

    nodeid: str
    outcome: str
    phase: str
    duration_seconds: float
    message: str


class JsonTestReport(TypedDict):
    """Top-level schema expected by verify-pr-evidence.mjs."""

    total: int
    passed: int
    failed: int
    skipped: int
    errors: int
    duration_seconds: float
    tests: list[TestCaseEntry]


class JsonReportPlugin:
    """Lightweight pytest plugin that captures test outcomes and timings."""

    def __init__(self) -> None:
        self.passed: int = 0
        self.failed: int = 0
        self.skipped: int = 0
        self.errors: int = 0
        self.tests: list[TestCaseEntry] = []

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        """Record pass, fail, skip, and setup/teardown error outcomes."""
        duration = round(float(report.duration), 6)

        if report.when == "call":
            if report.passed:
                self.passed += 1
                self.tests.append(
                    {
                        "nodeid": report.nodeid,
                        "outcome": "passed",
                        "phase": "call",
                        "duration_seconds": duration,
                    }
                )
            elif report.failed:
                self.failed += 1
                self.tests.append(
                    {
                        "nodeid": report.nodeid,
                        "outcome": "failed",
                        "phase": "call",
                        "duration_seconds": duration,
                        "message": report.longreprtext,
                    }
                )
            elif report.skipped:
                self.skipped += 1
                self.tests.append(
                    {
                        "nodeid": report.nodeid,
                        "outcome": "skipped",
                        "phase": "call",
                        "duration_seconds": duration,
                        "message": report.longreprtext,
                    }
                )
            return

        if report.when == "setup":
            if report.skipped:
                self.skipped += 1
                self.tests.append(
                    {
                        "nodeid": report.nodeid,
                        "outcome": "skipped",
                        "phase": "setup",
                        "duration_seconds": duration,
                        "message": report.longreprtext,
                    }
                )
            elif report.failed:
                self.errors += 1
                self.tests.append(
                    {
                        "nodeid": report.nodeid,
                        "outcome": "error",
                        "phase": "setup",
                        "duration_seconds": duration,
                        "message": report.longreprtext,
                    }
                )
            return

        if report.when == "teardown" and report.failed:
            self.errors += 1
            self.tests.append(
                {
                    "nodeid": report.nodeid,
                    "outcome": "error",
                    "phase": "teardown",
                    "duration_seconds": duration,
                    "message": report.longreprtext,
                }
            )

    def build_report(self, duration_seconds: float) -> JsonTestReport:
        """Build the final JSON-serializable report dictionary."""
        total = self.passed + self.failed + self.skipped + self.errors
        return {
            "total": total,
            "passed": self.passed,
            "failed": self.failed,
            "skipped": self.skipped,
            "errors": self.errors,
            "duration_seconds": round(duration_seconds, 6),
            "tests": self.tests,
        }


def parse_args(argv: Sequence[str] | None = None) -> tuple[Path, list[str]]:
    """Parse --json-report and forward remaining arguments to pytest."""
    parser = argparse.ArgumentParser(
        description="Run pytest and write a structured JSON test report."
    )
    parser.add_argument(
        "--json-report",
        required=True,
        help="Output file path for the JSON test report.",
    )
    namespace, pytest_args = parser.parse_known_args(argv)
    return Path(str(namespace.json_report)), pytest_args


def run_pytest_and_write_report(
    report_path: Path,
    pytest_args: list[str],
) -> int:
    """Execute pytest programmatically, write the JSON report, and return exit code."""
    plugin = JsonReportPlugin()
    start = time.perf_counter()
    exit_code = int(pytest.main(pytest_args, plugins=[plugin]))
    elapsed = time.perf_counter() - start

    report_payload = plugin.build_report(elapsed)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(
        json.dumps(report_payload, indent=2) + "\n",
        encoding="utf-8",
    )
    return exit_code


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning pytest's exit code."""
    report_path, pytest_args = parse_args(argv)
    return run_pytest_and_write_report(report_path, pytest_args)


if __name__ == "__main__":
    sys.exit(main())
