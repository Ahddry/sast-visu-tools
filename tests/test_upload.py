"""Tests of the tracking rules and of the upload command, with an in-memory store."""

import json
import os
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import asdict, replace
from pathlib import Path
from uuid import uuid4

import bson
import pytest

from copper import cli
from copper.cli import main
from copper.jsontools import ReportError
from copper.model import (
    Finding,
    Location,
    Report,
    Rule,
    RuleSet,
    Scan,
    ScanError,
    Severity,
    Source,
    Suppression,
    SuppressionKind,
    Tool,
    report_to_dict,
)
from copper.mongo import MongoStore, finding_from, human_defaults
from copper.tracking import Status, TrackedFinding, TrackedVulnerability
from copper.upload import Inventory, Options, Project, ScanRecord, Summary, upload


class MemoryStore:
    """Store keeping everything in dictionaries."""

    def __init__(self) -> None:
        """Start empty."""
        self.projects: dict[str, Project] = {}
        self.scans: dict[tuple[str, str], ScanRecord] = {}
        self.tracked: dict[str, dict[str, TrackedFinding]] = {}
        self.vulnerable: dict[str, dict[str, TrackedVulnerability]] = {}
        self.inventories: dict[str, Inventory] = {}

    @contextmanager
    def lock(self, project: str) -> Iterator[Project]:
        """Create the project if needed."""
        yield self.projects.setdefault(project, Project(project))

    def scan_summary(self, project: str, report_id: str) -> Summary | None:
        """Effect of a known report."""
        record = self.scans.get((project, report_id))
        return record.summary if record else None

    def findings(self, project: str) -> dict[str, TrackedFinding]:
        """Followed findings."""
        return dict(self.tracked.get(project, {}))

    def save_findings(self, project: str, findings: Iterable[TrackedFinding]) -> None:
        """Keep findings by fingerprint."""
        self.tracked.setdefault(project, {}).update({f.fingerprint: f for f in findings})

    def vulnerabilities(self, project: str) -> dict[str, TrackedVulnerability]:
        """Followed dependency vulnerabilities."""
        return dict(self.vulnerable.get(project, {}))

    def save_vulnerabilities(
        self, project: str, vulnerabilities: Iterable[TrackedVulnerability]
    ) -> None:
        """Keep vulnerabilities by fingerprint."""
        items = {v.fingerprint: v for v in vulnerabilities}
        self.vulnerable.setdefault(project, {}).update(items)

    def save_inventory(self, project: str, inventory: Inventory) -> None:
        """Keep the latest inventory."""
        self.inventories[project] = inventory

    def save_project(self, project: Project) -> None:
        """Keep the project."""
        self.projects[project.name] = project

    def check_scan(self, project: str, record: ScanRecord) -> None:
        """Accept any size."""

    def save_scan(self, project: str, record: ScanRecord) -> None:
        """Keep the scan."""
        self.scans[(project, record.report.report_id)] = record


def finding(fingerprint: str | None, path: str = "a.py", rule_set: str = "default") -> Finding:
    """A finding with only what tracking reads."""
    return Finding(
        fingerprint=fingerprint,
        rule=Rule(f"rule-{fingerprint}", rule_set=rule_set),
        title="Title",
        severity=Severity.HIGH,
        message="Message",
        location=Location(path, 1),
    )


def report(
    *findings: Finding,
    day: int = 1,
    branch: str | None = "main",
    tool: str = "opengrep",
    rule_sets: tuple[str, ...] = ("default",),
    scanned: tuple[str, ...] = ("a.py", "b.py"),
    errors: tuple[ScanError, ...] = (),
) -> Report:
    """A scan made on a given day."""
    return Report(
        report_id=str(uuid4()),
        scan=Scan(
            started_at=f"2027-01-{day:02d}T10:00:00+01:00",
            tool=Tool(tool),
            rule_sets=tuple(RuleSet(name) for name in rule_sets),
            scanned_paths=scanned,
            errors=errors,
        ),
        source=Source(branch=branch),
        findings=findings,
    )


def send(
    store: MemoryStore,
    scanned: Report,
    *,
    source: Path | None = None,
    files_listed: bool = True,
    track_branch: bool = False,
) -> Summary:
    """Upload to the project "app"."""
    options = Options(
        project="app", source=source, files_listed=files_listed, track_branch=track_branch
    )
    summary, _ = upload(store, scanned, options)
    return summary


def statuses(store: MemoryStore) -> dict[str, Status]:
    """Status of each followed finding."""
    return {key: item.status for key, item in store.tracked["app"].items()}


def test_findings_are_fixed_then_reopened() -> None:
    """A finding keeps its first scan and its history through its life."""
    store = MemoryStore()
    assert send(store, report(finding("x"), finding("y"), finding(None))) == Summary(
        True, 2, 0, 0, 0, 1
    )
    assert send(store, report(finding("x"), day=2)) == Summary(True, 0, 0, 1, 1, 0)
    assert statuses(store) == {"x": Status.OPEN, "y": Status.FIXED}
    assert send(store, report(finding("x"), finding("y"), day=3)).reopened == 1
    item = store.tracked["app"]["y"]
    assert (item.status, item.fixed) == (Status.OPEN, None)
    assert [e.kind.value for e in item.history] == ["detected", "fixed", "reopened"]
    assert item.first_seen.at.startswith("2027-01-01")


@pytest.mark.parametrize(
    "second",
    [
        report(day=2, tool="gosec"),
        report(day=2, rule_sets=("gitlab",)),
        report(day=2, scanned=("b.py",)),
        report(day=2, errors=(ScanError("boom", path="a.py"),)),
    ],
)
def test_absence_is_not_always_a_fix(second: Report) -> None:
    """Another tool or rule set, a file not analysed or in error close nothing."""
    store = MemoryStore()
    send(store, report(finding("x")))
    assert send(store, second).fixed == 0
    assert statuses(store) == {"x": Status.OPEN}


def test_semgrep_and_opengrep_are_one_tool_and_sarif_lists_no_file() -> None:
    """Switching engine closes findings; without a file list, the scan covers the project."""
    store = MemoryStore()
    send(store, report(finding("x")))
    later = report(day=2, tool="Semgrep OSS", scanned=())
    assert send(store, later, files_listed=False).fixed == 1


def test_deleted_file_needs_the_sources(tmp_path: Path) -> None:
    """A removed file is no longer scanned: only the sources show it is gone."""
    (tmp_path / "b.py").touch()
    store = MemoryStore()
    send(store, report(finding("x")))
    assert send(store, report(day=2, scanned=("b.py",))).fixed == 0
    assert send(store, report(day=3, scanned=("b.py",)), source=tmp_path).fixed == 1
    with pytest.raises(ValueError, match="none of the scanned files"):
        send(store, report(day=4, scanned=("nowhere.py",)), source=tmp_path)


def test_only_newer_scans_of_the_tracked_branch_change_findings() -> None:
    """Other branches and older scans are recorded and compared, nothing more."""
    store = MemoryStore()
    send(store, report(finding("x"), day=5))
    other = send(store, report(finding("z"), day=6, branch="feature"))
    assert (other.tracked, other.reason, other.new, other.fixed) == (False, "branch", 1, 1)
    assert send(store, report(day=4)).reason == "older"
    assert statuses(store) == {"x": Status.OPEN}
    assert len(store.scans) == 3
    assert send(store, report(day=7, branch=None)).reason == "branch"
    assert send(store, report(day=8, branch="next"), track_branch=True).fixed == 1
    assert store.projects["app"].tracked_branch == "next"


def test_same_report_is_uploaded_once() -> None:
    """A retried job changes nothing."""
    store = MemoryStore()
    scanned = report(finding("x"))
    first, added = upload(store, scanned, Options(project="app"))
    assert added
    assert upload(store, scanned, Options(project="app")) == (first, False)


def test_suppressed_findings_are_followed() -> None:
    """A silenced finding stays open and is marked."""
    store = MemoryStore()
    silenced = replace(finding("x"), suppression=Suppression(SuppressionKind.IN_SOURCE))
    send(store, report(silenced))
    item = store.tracked["app"]["x"]
    assert (item.status, item.suppressed) == (Status.OPEN, True)


def test_documents_can_be_stored_and_read_back() -> None:
    """BSON accepts the documents, and human fields do not overlap the scan ones."""
    store = MemoryStore()
    send(store, report(finding("x")))
    item = store.tracked["app"]["x"]
    assert finding_from(bson.decode(bson.encode(asdict(item) | human_defaults()))) == item
    assert not set(asdict(item)) & set(human_defaults())


def test_command_without_destination(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Uploading is optional unless required."""
    monkeypatch.delenv("COPPER_MONGODB_URI", raising=False)
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report_to_dict(report(finding("x")))))
    assert main(["upload", str(path)]) == 0
    assert "nothing uploaded" in capsys.readouterr().out
    assert main(["upload", str(path), "--require"]) == 2


def test_command_uploads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The command takes its destination from the environment."""
    store = MemoryStore()

    @contextmanager
    def opened(uri: str, database: str | None) -> Iterator[MemoryStore]:
        """Give the in-memory store."""
        yield store

    monkeypatch.setattr(cli, "open_store", opened)
    monkeypatch.setenv("COPPER_MONGODB_URI", "mongodb://example")
    monkeypatch.setenv("COPPER_PROJECT", "app")
    path = tmp_path / "report.json"
    path.write_text(json.dumps(report_to_dict(report(finding("x")))))
    assert main(["upload", str(path)]) == 0
    assert "1 new" in capsys.readouterr().out
    assert main(["upload", str(path)]) == 0
    assert "already uploaded" in capsys.readouterr().out


def test_unreachable_database_hides_the_password() -> None:
    """A connection error never prints credentials."""
    with pytest.raises(ValueError) as error:
        MongoStore("mongodb://user:s3cret@127.0.0.1:1/?serverSelectionTimeoutMS=100")
    assert "s3cret" not in str(error.value)


@pytest.mark.skipif(
    not os.environ.get("COPPER_TEST_MONGODB_URI"), reason="needs a MongoDB to write to"
)
def test_on_a_real_database() -> None:
    """The whole upload on MongoDB, in a database dropped afterwards."""
    uri, name = os.environ["COPPER_TEST_MONGODB_URI"], f"copper_test_{uuid4().hex[:8]}"
    store = MongoStore(uri, name)
    try:
        first = report(finding("x"), finding("y"))
        assert upload(store, first, Options(project="app"))[0].new == 2
        assert upload(store, first, Options(project="app"))[1] is False
        store._findings.update_one(
            {"fingerprint": "x"}, {"$set": {"qualification": "false_positive"}}
        )
        assert upload(store, report(day=2), Options(project="app"))[0].fixed == 2
        assert upload(store, report(finding("x"), day=3), Options(project="app"))[0].reopened == 1
        document = store._findings.find_one({"fingerprint": "x"})
        assert document is not None
        assert (document["status"], document["qualification"]) == ("open", "false_positive")
    finally:
        store._client.drop_database(name)
        store.close()


@pytest.mark.parametrize("date", ["28/12/2026", "0001-01-01T00:00:00+14:00"])
def test_unreadable_scan_date_stores_nothing(date: str) -> None:
    """A date that would block every later upload is refused first."""
    store = MemoryStore()
    bad = report(finding("a"))
    bad = replace(bad, scan=replace(bad.scan, started_at=date))
    with pytest.raises(ReportError, match="Invalid scan date"):
        send(store, bad)
    assert not store.tracked and not store.scans


def test_oversized_scan_changes_nothing() -> None:
    """The size is checked before the first write."""

    class Refusing(MemoryStore):
        """Store that finds every scan too large."""

        def check_scan(self, project: str, record: ScanRecord) -> None:
            """Refuse."""
            raise ReportError("Report too large")

    store = Refusing()
    with pytest.raises(ReportError, match="too large"):
        send(store, report(finding("a")))
    assert not store.tracked and not store.scans
