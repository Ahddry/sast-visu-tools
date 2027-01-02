"""Record a scan in a tracking store and update the findings of its project."""

import re
import unicodedata
from collections.abc import Iterable
from contextlib import AbstractContextManager
from dataclasses import dataclass, replace
from datetime import datetime
from pathlib import Path, PurePosixPath
from typing import Protocol

from copper.adapters.sarif import NO_LOCATION
from copper.jsontools import ReportError, as_int, as_object, optional_str
from copper.model import Report
from copper.sbom import Component
from copper.sca import ScaReport
from copper.tracking import (
    Outcome,
    ScanRef,
    TrackedFinding,
    TrackedVulnerability,
    update,
    update_vulnerabilities,
)

# Same rule as in the API contract.
_LETTERS = "A-Za-z0-9ÀÂÄÇÉÈÊËÎÏÔÖÙÛÜŸÆŒàâäçéèêëîïôöùûüÿæœ"
_PROJECT_NAME = re.compile(rf"[{_LETTERS}][{_LETTERS}._-]{{0,99}}")


def project_name(text: str) -> str:
    """Check a project name, in the Unicode form that makes two identical names equal."""
    name = unicodedata.normalize("NFC", text)
    if not _PROJECT_NAME.fullmatch(name):
        raise ReportError(
            f"Invalid project name {text!r}: letters (French accents allowed), digits, "
            "'.', '_' and '-', 100 characters at most, starting with a letter or a digit"
        )
    return name


@dataclass(frozen=True, slots=True)
class Project:
    """A followed project: one branch of one code base."""

    name: str
    tracked_branch: str | None = None
    # Dates of the latest scans that changed the findings, for code and for dependencies.
    last_tracked_at: str | None = None
    last_sca_tracked_at: str | None = None


@dataclass(frozen=True, slots=True)
class Summary:
    """Effect of an upload. For an untracked scan, what it would have changed."""

    tracked: bool
    new: int
    reopened: int
    still_open: int
    fixed: int
    untracked: int
    # Why the findings were left unchanged: "branch" or "older".
    reason: str | None = None


def summary_from(value: object) -> Summary:
    """Rebuild a summary from a stored or received document."""
    data = as_object(value, "summary")
    return Summary(
        data.get("tracked") is True,
        as_int(data.get("new"), "summary.new"),
        as_int(data.get("reopened"), "summary.reopened"),
        as_int(data.get("still_open"), "summary.still_open"),
        as_int(data.get("fixed"), "summary.fixed"),
        as_int(data.get("untracked"), "summary.untracked"),
        optional_str(data.get("reason")),
    )


@dataclass(frozen=True, slots=True)
class Inventory:
    """Dependencies of a project, as of its latest tracked scan."""

    report_id: str
    at: str
    components: tuple[Component, ...]


@dataclass(frozen=True, slots=True)
class ScanRecord:
    """Scan as stored: the whole report and what it did."""

    report: Report | ScaReport
    branch: str | None
    received_at: str
    summary: Summary


class Store(Protocol):
    """Persistence needed by an upload."""

    def lock(self, project: str) -> AbstractContextManager[Project]:
        """Create the project if needed and keep other uploads of it waiting."""
        ...

    def scan_summary(self, project: str, report_id: str) -> Summary | None:
        """Effect of a report already uploaded, or None."""
        ...

    def findings(self, project: str) -> dict[str, TrackedFinding]:
        """Followed findings by fingerprint."""
        ...

    def save_findings(self, project: str, findings: Iterable[TrackedFinding]) -> None:
        """Insert or update findings without touching their human fields."""
        ...

    def vulnerabilities(self, project: str) -> dict[str, TrackedVulnerability]:
        """Followed dependency vulnerabilities by fingerprint."""
        ...

    def save_vulnerabilities(
        self, project: str, vulnerabilities: Iterable[TrackedVulnerability]
    ) -> None:
        """Insert or update vulnerabilities without touching their human fields."""
        ...

    def save_inventory(self, project: str, inventory: Inventory) -> None:
        """Replace the list of dependencies of a project."""
        ...

    def save_project(self, project: Project) -> None:
        """Update a project."""
        ...

    def check_scan(self, project: str, record: ScanRecord) -> None:
        """Fail if the scan cannot be stored."""
        ...

    def save_scan(self, project: str, record: ScanRecord) -> None:
        """Add a scan."""
        ...


@dataclass(frozen=True, slots=True, kw_only=True)
class Options:
    """How to upload a report."""

    project: str
    # Overrides the branch written in the report.
    branch: str | None = None
    # Make this branch the tracked one.
    track_branch: bool = False
    # Root of the scanned code, to detect deleted files.
    source: Path | None = None
    # False when the format of the report does not list the analysed files.
    files_listed: bool = True
    # Deleted files, as told by a client that has the sources when the store does not.
    missing_paths: frozenset[str] = frozenset()


def _moment(text: str) -> datetime:
    """Parse a report date, taking a date without time zone as local."""
    try:
        return datetime.fromisoformat(text).astimezone()
    except (ValueError, OverflowError) as error:
        raise ReportError(f"Invalid scan date: {text!r}") from error


def check_source(source: Path, report: Report) -> None:
    """Refuse a wrong directory, which would make every file look deleted."""
    if not source.is_dir():
        raise ReportError(f"--source is not a directory: {source}")
    paths = report.scan.scanned_paths or tuple(f.location.path for f in report.findings)
    if paths and not any((source / path).is_file() for path in paths):
        raise ReportError(f"--source holds none of the scanned files: {source}")


def file_exists(root: Path, path: str) -> bool:
    """Tell whether the file of a finding is still there.

    A finding without file never goes. A path leaving the sources is not looked up: it may
    come from a server, which must not learn what else is on the machine.
    """
    if path == NO_LOCATION:
        return True
    relative = PurePosixPath(path)
    if relative.is_absolute() or ".." in relative.parts:
        return True
    return (root / relative).exists()


def _still_there(options: Options, path: str) -> bool:
    """Combine the two ways of knowing that a file was deleted."""
    if path in options.missing_paths and path != NO_LOCATION:
        return False
    return options.source is None or file_exists(options.source, path)


def _branch(options: Options, report: Report | ScaReport) -> str | None:
    """Branch of a scan, as given or as written in the report."""
    branch = options.branch or (report.source.branch if report.source else None)
    if options.track_branch and branch is None:
        raise ReportError("--track-branch needs a branch: use --branch")
    return branch


def _decide(
    project: Project, options: Options, branch: str | None, at: str, last: str | None
) -> tuple[Project, str | None]:
    """Set the tracked branch if needed, and tell why a scan must not change anything."""
    if branch and (options.track_branch or project.tracked_branch is None):
        project = replace(project, tracked_branch=branch)
    if project.tracked_branch and branch != project.tracked_branch:
        return project, "branch"
    if last and _moment(at) < _moment(last):
        return project, "older"
    return project, None


def _summary(
    outcome: Outcome[TrackedFinding] | Outcome[TrackedVulnerability], reason: str | None
) -> Summary:
    """Count the changes of a scan."""
    return Summary(
        reason is None,
        len(outcome.new),
        len(outcome.reopened),
        len(outcome.still_open),
        len(outcome.fixed),
        outcome.untracked,
        reason,
    )


def _check_date(report: Report | ScaReport) -> None:
    """Refuse an unreadable date before it is stored, where it would block later uploads."""
    if report.scan.started_at:
        _moment(report.scan.started_at)


def upload(store: Store, report: Report, options: Options) -> tuple[Summary, bool]:
    """Store a scan. Return its effect, and False when it had already been uploaded.

    Only a scan of the tracked branch, newer than the previous one, changes the findings.
    """
    if options.source is not None:
        check_source(options.source, report)
    _check_date(report)
    branch = _branch(options, report)

    with store.lock(options.project) as project:
        previous = store.scan_summary(project.name, report.report_id)
        if previous is not None:
            return previous, False
        received = datetime.now().astimezone().isoformat(timespec="seconds")
        at = report.scan.started_at or received
        project, reason = _decide(project, options, branch, at, project.last_tracked_at)
        outcome = update(
            store.findings(project.name),
            report,
            ScanRef(report.report_id, at),
            files_listed=options.files_listed,
            exists=lambda path: _still_there(options, path),
        )
        summary = _summary(outcome, reason)
        record = ScanRecord(report, branch, received, summary)
        store.check_scan(project.name, record)
        # The scan is written last: an interrupted upload can simply be run again.
        if reason is None:
            store.save_findings(project.name, outcome.changed)
            project = replace(project, last_tracked_at=at)
        store.save_project(project)
        store.save_scan(project.name, record)
    return summary, True


def upload_dependencies(
    store: Store,
    report: ScaReport,
    options: Options,
    components: tuple[Component, ...] | None = None,
) -> tuple[Summary, bool]:
    """Store a dependency scan and, with an SBOM, the list of dependencies of the project.

    A vulnerability is closed only when something was checked: no scan error, a non-empty
    SBOM when one is given, and for a raw report without SBOM, at least one finding.
    """
    branch = _branch(options, report)
    checked = report.sbom_tool is not None or bool(report.findings)
    if components is not None:
        checked = bool(components)
    closable = checked and not report.scan.errors
    _check_date(report)

    with store.lock(options.project) as project:
        previous = store.scan_summary(project.name, report.report_id)
        if previous is not None:
            return previous, False
        received = datetime.now().astimezone().isoformat(timespec="seconds")
        at = report.scan.started_at or received
        project, reason = _decide(project, options, branch, at, project.last_sca_tracked_at)
        outcome = update_vulnerabilities(
            store.vulnerabilities(project.name),
            report,
            ScanRef(report.report_id, at),
            closable=closable,
        )
        summary = _summary(outcome, reason)
        record = ScanRecord(report, branch, received, summary)
        store.check_scan(project.name, record)
        if reason is None:
            store.save_vulnerabilities(project.name, outcome.changed)
            if components:
                inventory = Inventory(report.report_id, at, components)
                store.save_inventory(project.name, inventory)
            project = replace(project, last_sca_tracked_at=at)
        store.save_project(project)
        store.save_scan(project.name, record)
    return summary, True
