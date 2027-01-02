"""Write a report as SARIF 2.1.0, for tools that do not read the native format.

SARIF cannot carry everything: the native JSON stays the complete report.
"""

from urllib.parse import quote

from copper.adapters.sarif import FINGERPRINT_KEY
from copper.model import Finding, Report, ScanError, Severity, SuppressionKind
from copper.sca import ScaReport

_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
# Level and "security-severity" score, the GitHub convention, of each severity.
_LEVELS = {
    Severity.CRITICAL: ("error", "9.5"),
    Severity.HIGH: ("error", "8.0"),
    Severity.MEDIUM: ("warning", "5.0"),
    Severity.LOW: ("note", "2.0"),
    Severity.INFO: ("none", None),
}


def _rule(finding: Finding) -> dict[str, object]:
    """Describe a rule from the first finding that uses it."""
    level, score = _LEVELS[finding.severity]
    tags = [w.id for w in finding.cwe] + [f"OWASP-{o.id}" for o in finding.owasp]
    properties: dict[str, object] = {"tags": ["security", *tags]}
    if score:
        properties["security-severity"] = score
    rule: dict[str, object] = {
        "id": finding.rule.id,
        "shortDescription": {"text": finding.title},
        "defaultConfiguration": {"level": level},
        "properties": properties,
    }
    if finding.rule.url:
        rule["helpUri"] = finding.rule.url
    return rule


def _result(finding: Finding) -> dict[str, object]:
    """Convert one finding."""
    level, score = _LEVELS[finding.severity]
    result: dict[str, object] = {
        "ruleId": finding.rule.id,
        "level": level,
        "message": {"text": finding.message},
    }
    if score:
        result["properties"] = {"security-severity": score}
    location = finding.location
    if location.start_line > 0:
        region: dict[str, object] = {"startLine": location.start_line}
        for key, value in (
            ("startColumn", location.start_column),
            ("endLine", location.end_line),
            ("endColumn", location.end_column),
        ):
            if value is not None:
                region[key] = value
        if finding.snippet is not None:
            region["snippet"] = {"text": finding.snippet}
        physical = {"artifactLocation": {"uri": quote(location.path)}, "region": region}
        result["locations"] = [{"physicalLocation": physical}]
    if finding.fingerprint:
        result["partialFingerprints"] = {FINGERPRINT_KEY: finding.fingerprint}
    if finding.suppression:
        kind = "inSource" if finding.suppression.kind is SuppressionKind.IN_SOURCE else "external"
        suppression = {"kind": kind}
        if finding.suppression.justification:
            suppression["justification"] = finding.suppression.justification
        result["suppressions"] = [suppression]
    return result


def _add_errors(run: dict[str, object], errors: tuple[ScanError, ...]) -> None:
    """Write the scan errors of a run, so that an incomplete scan does not look clean."""
    if errors:
        notifications = [
            {
                "level": "warning" if (e.level or "").startswith("warn") else "error",
                "message": {"text": e.message},
            }
            for e in errors
        ]
        run["invocations"] = [
            {"executionSuccessful": True, "toolExecutionNotifications": notifications}
        ]


def report_to_sarif(report: Report) -> dict[str, object]:
    """Serialise a report as a single SARIF run."""
    rules: dict[str, dict[str, object]] = {}
    for finding in report.findings:
        rules.setdefault(finding.rule.id, _rule(finding))
    driver: dict[str, object] = {"name": report.scan.tool.name, "rules": list(rules.values())}
    if report.scan.tool.version:
        driver["semanticVersion"] = report.scan.tool.version
    run: dict[str, object] = {
        "tool": {"driver": driver},
        "results": [_result(finding) for finding in report.findings],
    }
    _add_errors(run, report.scan.errors)
    return {"$schema": _SCHEMA, "version": "2.1.0", "runs": [run]}


def sca_to_sarif(report: ScaReport) -> dict[str, object]:
    """Serialise a dependency report. Only direct dependencies have a file to point at."""
    rules: dict[str, dict[str, object]] = {}
    results: list[dict[str, object]] = []
    for finding in report.findings:
        level, score = _LEVELS[finding.severity]
        package = finding.package
        if finding.vulnerability_id not in rules:
            properties: dict[str, object] = {
                "tags": ["security", "dependency", *(w.id for w in finding.cwe)]
            }
            if score:
                properties["security-severity"] = score
            rule: dict[str, object] = {
                "id": finding.vulnerability_id,
                "shortDescription": {"text": finding.title},
                "properties": properties,
            }
            if finding.url:
                rule["helpUri"] = finding.url
            rules[finding.vulnerability_id] = rule
        message = f"{finding.vulnerability_id} in {package.name} {package.version}"
        if finding.fixed_versions:
            message += f", fixed in {', '.join(finding.fixed_versions)}"
        location: dict[str, object] = {
            "logicalLocations": [{"fullyQualifiedName": package.purl or package.name}]
        }
        if finding.manifests:
            location["physicalLocation"] = {
                "artifactLocation": {"uri": quote(finding.manifests[0])},
                "region": {"startLine": 1},
            }
        result: dict[str, object] = {
            "ruleId": finding.vulnerability_id,
            "level": level,
            "message": {"text": message},
            "locations": [location],
            "partialFingerprints": {FINGERPRINT_KEY: finding.fingerprint},
        }
        if score:
            result["properties"] = {"security-severity": score}
        if finding.suppressed:
            result["suppressions"] = [{"kind": "external"}]
        results.append(result)
    driver: dict[str, object] = {"name": report.scan.tool.name, "rules": list(rules.values())}
    if report.scan.tool.version:
        driver["semanticVersion"] = report.scan.tool.version
    run: dict[str, object] = {"tool": {"driver": driver}, "results": results}
    _add_errors(run, report.scan.errors)
    return {"$schema": _SCHEMA, "version": "2.1.0", "runs": [run]}
