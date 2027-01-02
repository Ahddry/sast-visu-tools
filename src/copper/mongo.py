"""Tracking store on MongoDB. Needs the "mongodb" extra."""

import re
import time
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import bson
from bson.errors import BSONError
from pymongo import ASCENDING, MongoClient, UpdateOne
from pymongo.errors import PyMongoError

from copper.jsontools import (
    ReportError,
    as_int,
    as_list,
    as_object,
    as_str,
    optional_str,
    str_tuple,
)
from copper.model import Severity, report_to_dict
from copper.sca import ScaReport, sca_to_dict
from copper.tracking import (
    Event,
    EventKind,
    Qualification,
    ScanRef,
    Status,
    TrackedFinding,
    TrackedVulnerability,
)
from copper.upload import Inventory, Project, ScanRecord, Summary, summary_from

DEFAULT_DATABASE = "copper"
# A lock left by a killed job expires after this delay.
_LOCK_DURATION = timedelta(minutes=5)
_LOCK_ATTEMPTS = 60
# Largest document MongoDB accepts.
_MAX_DOCUMENT = 16 * 1024 * 1024
_CREDENTIALS = re.compile(r"//[^/\s]*@")


def human_defaults() -> dict[str, object]:
    """Fields owned by people, written only when a finding is first stored."""
    return {
        "qualification": Qualification.TO_QUALIFY.value,
        "severity_override": None,
        "comments": [],
    }


@contextmanager
def _guard() -> Iterator[None]:
    """Turn database errors into readable ones, without any credential."""
    try:
        yield
    except (PyMongoError, BSONError) as error:
        message = _CREDENTIALS.sub("//***@", str(error))[:500]
        raise ReportError(f"MongoDB: {message}") from None


def _ref_from(value: object) -> ScanRef:
    """Rebuild a scan reference."""
    data = as_object(value, "scan reference")
    return ScanRef(as_str(data.get("report_id"), "report_id"), as_str(data.get("at"), "at"))


def _history_from(value: object) -> tuple[Event, ...]:
    """Rebuild the automatic history of a finding."""
    return tuple(
        Event(
            EventKind(as_str(item.get("kind"), "kind")),
            as_str(item.get("report_id"), "report_id"),
            as_str(item.get("at"), "at"),
        )
        for item in (as_object(entry, "history[]") for entry in as_list(value, "history"))
    )


def vulnerability_from(value: object) -> TrackedVulnerability:
    """Rebuild a followed dependency vulnerability, ignoring the human fields."""
    data = as_object(value, "vulnerability")
    direct, kev, epss = data.get("direct"), data.get("kev"), data.get("epss")
    return TrackedVulnerability(
        fingerprint=as_str(data.get("fingerprint"), "fingerprint"),
        status=Status(as_str(data.get("status"), "status")),
        vulnerability_id=as_str(data.get("vulnerability_id"), "vulnerability_id"),
        package=as_str(data.get("package"), "package"),
        name=as_str(data.get("name"), "name"),
        versions=str_tuple(data.get("versions")),
        severity=Severity(as_str(data.get("severity"), "severity")),
        title=as_str(data.get("title"), "title"),
        fixed_versions=str_tuple(data.get("fixed_versions")),
        direct=direct if isinstance(direct, bool) else None,
        kev=kev if isinstance(kev, bool) else None,
        epss=float(epss) if isinstance(epss, int | float) else None,
        tool=as_str(data.get("tool"), "tool"),
        suppressed=data.get("suppressed") is True,
        first_seen=_ref_from(data.get("first_seen")),
        last_seen=_ref_from(data.get("last_seen")),
        fixed=None if data.get("fixed") is None else _ref_from(data.get("fixed")),
        history=_history_from(data.get("history")),
    )


def finding_from(value: object) -> TrackedFinding:
    """Rebuild a followed finding from its document, ignoring the human fields."""
    data = as_object(value, "finding")
    return TrackedFinding(
        fingerprint=as_str(data.get("fingerprint"), "fingerprint"),
        status=Status(as_str(data.get("status"), "status")),
        tool=as_str(data.get("tool"), "tool"),
        rule_id=as_str(data.get("rule_id"), "rule_id"),
        rule_set=optional_str(data.get("rule_set")),
        title=as_str(data.get("title"), "title"),
        severity=Severity(as_str(data.get("severity"), "severity")),
        path=as_str(data.get("path"), "path"),
        start_line=as_int(data.get("start_line"), "start_line"),
        suppressed=data.get("suppressed") is True,
        first_seen=_ref_from(data.get("first_seen")),
        last_seen=_ref_from(data.get("last_seen")),
        fixed=None if data.get("fixed") is None else _ref_from(data.get("fixed")),
        history=_history_from(data.get("history")),
    )


def _scan_document(project: str, record: ScanRecord) -> dict[str, object]:
    """Document of a scan, with its whole report."""
    report = record.report
    return {
        "project": project,
        "report_id": report.report_id,
        "branch": record.branch,
        "received_at": record.received_at,
        "summary": asdict(record.summary),
        "kind": "sca" if isinstance(report, ScaReport) else "sast",
        "report": sca_to_dict(report) if isinstance(report, ScaReport) else report_to_dict(report),
    }


class MongoStore:
    """Collections "projects", "scans", "findings", "vulnerabilities" and "inventories"."""

    def __init__(self, uri: str, database: str = DEFAULT_DATABASE) -> None:
        """Connect and create the unique indexes."""
        with _guard():
            self._client: MongoClient[dict[str, object]] = MongoClient(
                uri, serverSelectionTimeoutMS=10_000
            )
            db = self._client[database]
            self._projects = db["projects"]
            self._scans = db["scans"]
            self._findings = db["findings"]
            self._vulnerabilities = db["vulnerabilities"]
            self._inventories = db["inventories"]
            self._projects.create_index([("name", ASCENDING)], unique=True)
            self._scans.create_index(
                [("project", ASCENDING), ("report_id", ASCENDING)], unique=True
            )
            self._findings.create_index(
                [("project", ASCENDING), ("fingerprint", ASCENDING)], unique=True
            )
            self._vulnerabilities.create_index(
                [("project", ASCENDING), ("fingerprint", ASCENDING)], unique=True
            )
            self._inventories.create_index([("project", ASCENDING)], unique=True)
            # "Which projects use this package?"
            self._inventories.create_index([("components.purl", ASCENDING)])

    def close(self) -> None:
        """Close the connection."""
        self._client.close()

    @contextmanager
    def lock(self, project: str) -> Iterator[Project]:
        """Serialise the uploads of a project, without needing a replica set."""
        owner = str(uuid4())
        with _guard():
            self._projects.update_one(
                {"name": project}, {"$setOnInsert": {"name": project}}, upsert=True
            )
            for _ in range(_LOCK_ATTEMPTS):
                now = datetime.now(UTC)
                document = self._projects.find_one_and_update(
                    {
                        "name": project,
                        "$or": [{"locked_until": None}, {"locked_until": {"$lt": now}}],
                    },
                    {"$set": {"locked_until": now + _LOCK_DURATION, "lock_owner": owner}},
                )
                if document is not None:
                    break
                time.sleep(1)
            else:
                raise ReportError(f"Project '{project}' is locked by another upload")
        try:
            yield Project(
                project,
                optional_str(document.get("tracked_branch")),
                optional_str(document.get("last_tracked_at")),
                optional_str(document.get("last_sca_tracked_at")),
            )
        finally:
            with _guard():
                self._projects.update_one(
                    {"name": project, "lock_owner": owner},
                    {"$set": {"locked_until": None, "lock_owner": None}},
                )

    def scan_summary(self, project: str, report_id: str) -> Summary | None:
        """Effect of a report already uploaded, or None."""
        with _guard():
            document = self._scans.find_one({"project": project, "report_id": report_id})
        if document is None:
            return None
        return summary_from(document.get("summary"))

    def findings(self, project: str) -> dict[str, TrackedFinding]:
        """Followed findings by fingerprint."""
        with _guard():
            documents = list(self._findings.find({"project": project}))
        found = [finding_from(document) for document in documents]
        return {finding.fingerprint: finding for finding in found}

    def save_findings(self, project: str, findings: Iterable[TrackedFinding]) -> None:
        """Write the scan fields; the human ones are only set on insertion."""
        operations = [
            UpdateOne(
                {"project": project, "fingerprint": finding.fingerprint},
                {"$set": asdict(finding), "$setOnInsert": human_defaults()},
                upsert=True,
            )
            for finding in findings
        ]
        if operations:
            with _guard():
                self._findings.bulk_write(operations, ordered=False)

    def vulnerabilities(self, project: str) -> dict[str, TrackedVulnerability]:
        """Followed dependency vulnerabilities by fingerprint."""
        with _guard():
            documents = list(self._vulnerabilities.find({"project": project}))
        found = [vulnerability_from(document) for document in documents]
        return {item.fingerprint: item for item in found}

    def save_vulnerabilities(
        self, project: str, vulnerabilities: Iterable[TrackedVulnerability]
    ) -> None:
        """Write the scan fields; the human ones are only set on insertion."""
        operations = [
            UpdateOne(
                {"project": project, "fingerprint": item.fingerprint},
                {"$set": asdict(item), "$setOnInsert": human_defaults()},
                upsert=True,
            )
            for item in vulnerabilities
        ]
        if operations:
            with _guard():
                self._vulnerabilities.bulk_write(operations, ordered=False)

    def save_inventory(self, project: str, inventory: Inventory) -> None:
        """Replace the list of dependencies of a project."""
        with _guard():
            self._inventories.replace_one(
                {"project": project}, {"project": project, **asdict(inventory)}, upsert=True
            )

    def save_project(self, project: Project) -> None:
        """Update a project, keeping the lock fields."""
        with _guard():
            self._projects.update_one({"name": project.name}, {"$set": asdict(project)})

    def check_scan(self, project: str, record: ScanRecord) -> None:
        """Refuse a scan too large for one document, before anything is written."""
        if len(bson.encode(_scan_document(project, record))) > _MAX_DOCUMENT:
            raise ReportError("Report too large for MongoDB (16 MiB): split the scan")

    def save_scan(self, project: str, record: ScanRecord) -> None:
        """Add a scan with its whole report."""
        with _guard():
            self._scans.insert_one(_scan_document(project, record))
