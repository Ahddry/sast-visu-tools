"""Tests of the gate."""

from pathlib import Path

import pytest

from copper.cli import main
from copper.gate import Thresholds, evaluate
from copper.model import (
    Finding,
    Location,
    Report,
    Rule,
    Scan,
    Severity,
    Suppression,
    SuppressionKind,
    Tool,
)

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def no_break_glass(monkeypatch: pytest.MonkeyPatch) -> None:
    """Start without any bypass."""
    monkeypatch.delenv("COPPER_BREAK_GLASS", raising=False)


def report(*severities: Severity, suppressed: int = 0) -> Report:
    """Make a report with the given severities, plus suppressed High findings."""
    location = Location("a.py", 1)
    findings = [
        Finding(rule=Rule("r"), title="t", severity=severity, message="m", location=location)
        for severity in severities
    ]
    silenced = Finding(
        rule=Rule("r"),
        title="t",
        severity=Severity.HIGH,
        message="m",
        location=location,
        suppression=Suppression(SuppressionKind.IN_SOURCE),
    )
    return Report(scan=Scan(tool=Tool("t")), findings=(*findings, *[silenced] * suppressed))


@pytest.mark.parametrize(("limit", "passed"), [(1, False), (2, True), (3, True)])
def test_count_limit_counts_critical_and_high(limit: int, passed: bool) -> None:
    """Reaching the limit is allowed, going above is not."""
    scanned = report(Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, suppressed=5)
    result = evaluate(scanned, Thresholds(max_high=limit))
    assert (result.high, result.total, result.passed) == (2, 3, passed)


@pytest.mark.parametrize(
    ("minimum", "limit", "passed"),
    [(None, 20, False), (None, 25, True), (2, 0, True), (1, 0, False)],
)
def test_percentage_limit_and_its_minimum(minimum: int | None, limit: float, passed: bool) -> None:
    """One High out of four is 25%, ignored below the minimum count."""
    scanned = report(Severity.HIGH, *[Severity.LOW] * 3)
    assert evaluate(scanned, Thresholds(max_high_percent=limit, min_high=minimum)).passed is passed


def test_either_limit_fails_the_gate() -> None:
    """Limits are independent."""
    result = evaluate(report(Severity.HIGH), Thresholds(max_high=5, max_high_percent=50))
    assert [check.passed for check in result.checks] == [True, False]
    assert not result.passed


@pytest.mark.parametrize("severities", [(), (Severity.LOW,)])
def test_reports_without_high_findings_pass(severities: tuple[Severity, ...]) -> None:
    """Zero limits are met by a clean report, even an empty one."""
    assert evaluate(report(*severities), Thresholds(max_high=0, max_high_percent=0)).passed


@pytest.mark.parametrize(
    ("options", "code"),
    [
        (["--max-high", "0"], 0),
        (["--max-high", "0", "--enforce"], 1),
        (["--max-high", "10", "--enforce"], 0),
        ([], 2),
        (["--max-high", "-1"], 2),
        (["--max-high-percent", "101"], 2),
        (["--max-high", "1", "--min-high", "2"], 2),
    ],
)
def test_exit_codes(options: list[str], code: int) -> None:
    """The sample Semgrep report has one High finding."""
    assert main(["gate", str(FIXTURES / "semgrep.json"), *options]) == code


@pytest.mark.parametrize(
    ("value", "code"),
    [("hotfix for incident 12", 0), ("", 1), ("  \n\t ", 1)],
)
def test_break_glass_needs_a_reason(
    value: str,
    code: int,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A reason lets an exceeded limit through, and stays in the log."""
    monkeypatch.setenv("COPPER_BREAK_GLASS", value)
    command = ["gate", str(FIXTURES / "semgrep.json"), "--max-high", "0", "--enforce"]
    assert main(command) == code
    out = capsys.readouterr().out
    assert "FAIL max-high" in out
    assert ("Break-glass reason: hotfix for incident 12" in out) is (code == 0)


def test_break_glass_reason_stays_on_one_line(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A reason cannot start a line of its own, such as a CI log command."""
    monkeypatch.setenv("COPPER_BREAK_GLASS", "urgent\n::error::forged\r\x1b[2J")
    main(["gate", str(FIXTURES / "semgrep.json"), "--max-high", "0", "--enforce"])
    out = capsys.readouterr().out
    assert "Break-glass reason: urgent ::error::forged [2J\n" in out
    assert "\x1b" not in out


def test_break_glass_does_not_hide_a_broken_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only an exceeded limit is bypassed, not a missing report."""
    monkeypatch.setenv("COPPER_BREAK_GLASS", "hotfix")
    assert main(["gate", str(tmp_path / "none.json"), "--max-high", "0", "--enforce"]) == 2


def test_unreadable_report_is_not_a_pass(tmp_path: Path) -> None:
    """A missing report must never look like a successful gate."""
    assert main(["gate", str(tmp_path / "none.json"), "--max-high", "0"]) == 2


def test_unparsable_report_is_not_a_blocked_gate(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Exit code 2, not the 1 of a blocking gate."""
    report = tmp_path / "deep.json"
    report.write_text("[" * 200_000)
    assert main(["gate", "--max-high", "0", str(report)]) == 2
    assert capsys.readouterr().err.startswith("copper: ")
