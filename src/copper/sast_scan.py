"""Run Semgrep or Opengrep and turn the result into a complete report."""

import os
import re
import shutil
import subprocess
import tempfile
import time
from collections.abc import Callable, Sequence
from dataclasses import replace
from datetime import datetime
from enum import StrEnum
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from copper.adapters.semgrep import parse_semgrep
from copper.jsontools import ReportError, as_list, as_object, as_str, load_json
from copper.model import Report, ScanError, Source, Tool
from copper.rulesets import (
    CACHE_MARKER,
    DEFAULT,
    DEFAULT_REFERENCE,
    PINNED,
    Fetch,
    describe,
    download,
    fetch_rules,
)

# Engines prefix the identifier of a local rule with the folders of its file, which depend on
# the machine. Everything up to our marker is replaced by the name of the set.
_LOCAL_ID = re.compile(rf"^(?:.*\.)?{CACHE_MARKER}\.([a-z-]+)\.[0-9a-f]{{12}}\.")
# The same prefix quoted inside an error message.
_QUOTED_ID = re.compile(rf"(?:[\w-]*\.)*{CACHE_MARKER}\.([a-z-]+)\.[0-9a-f]{{12}}\.")
# Variables naming the branch when a CI checks out a detached commit.
_CI_BRANCHES = ("GITHUB_REF_NAME", "CI_COMMIT_REF_NAME", "BRANCH_NAME")

# Told the name of each slow step, for a display.
Step = Callable[[str], None]


def silent(description: str) -> None:
    """Ignore the steps."""


class Engine(StrEnum):
    """Supported scanners."""

    OPENGREP = "opengrep"
    SEMGREP = "semgrep"


def build_command(
    engine: Engine, executable: str, configs: Sequence[str], output: Path, target: str
) -> list[str]:
    """Command line of a scan. Only Semgrep knows about metrics and version checks."""
    command = [executable, "scan"]
    if engine is Engine.SEMGREP:
        command += ["--metrics=off", "--disable-version-check"]
    for config in configs:
        command += ["--config", config]
    return [*command, "--json", "--output", str(output), "--quiet", "--", target]


def _failure_detail(output: Path, printed: str) -> str:
    """Why a scan failed. In quiet mode the engines only say it inside their JSON report."""
    try:
        errors = as_list(as_object(load_json(output), "report").get("errors"), "errors")
        messages = [as_str(as_object(e, "errors[]").get("message"), "message") for e in errors]
    except (ReportError, OSError):
        messages = []
    detail = "\n".join(_QUOTED_ID.sub(r"\1.", m)[:300] for m in messages[:5])
    if len(messages) > 5:
        detail += f"\n({len(messages) - 5} more errors)"
    return detail or printed.strip()[-2000:] or "no error message"


def tool_environment() -> dict[str, str]:
    """Environment of the scanners, without the settings and secrets of copper."""
    return {k: v for k, v in os.environ.items() if not k.startswith("COPPER_")}


def _run_engine(engine: Engine, configs: Sequence[str], root: Path, target: str) -> object:
    """Run the scanner from the project root, so that reported paths are relative to it."""
    executable = shutil.which(engine.value)
    if executable is None:
        other = Engine.SEMGREP if engine is Engine.OPENGREP else Engine.OPENGREP
        raise ReportError(f"{engine.value} is not installed (or use --engine {other.value})")
    with tempfile.TemporaryDirectory(prefix="copper-") as temporary:
        output = Path(temporary) / "report.json"
        command = build_command(engine, executable, configs, output, target)
        # The command is a fixed list of arguments, without any shell.
        done = subprocess.run(  # noqa: S603
            command, cwd=root, env=tool_environment(), capture_output=True, text=True
        )
        # 0: success, 1: success with findings. Anything else is a failed scan.
        if done.returncode not in (0, 1) or not output.is_file():
            detail = _failure_detail(output, done.stderr or done.stdout)
            raise ReportError(f"{engine.value} failed with code {done.returncode}: {detail}")
        return load_json(output)


def _strip_local_prefixes(document: object) -> dict[str, str]:
    """Rename local rules in place, and return the set of each of them."""
    sets: dict[str, str] = {}
    for item in as_list(as_object(document, "report").get("results"), "results"):
        result = as_object(item, "results[]")
        check_id = as_str(result.get("check_id"), "results[].check_id")
        match = _LOCAL_ID.match(check_id)
        if match:
            renamed = f"{match[1]}.{check_id[match.end() :]}"
            result["check_id"] = renamed
            sets[renamed] = match[1]
    return sets


def _clean_message(error: ScanError) -> ScanError:
    """Remove the location of the rule cache from an error message."""
    return replace(error, message=_QUOTED_ID.sub(r"\1.", error.message))


def _git(root: Path, *arguments: str) -> str | None:
    """Ask Git about the project, silently giving up when it cannot answer."""
    executable = shutil.which("git")
    if executable is None:
        return None
    done = subprocess.run(  # noqa: S603
        [executable, "-C", str(root), *arguments], capture_output=True, text=True
    )
    return done.stdout.strip() or None if done.returncode == 0 else None


def clean_url(url: str) -> str:
    """Drop credentials, query and fragment from a repository URL."""
    if "://" not in url:
        return url
    parts = urlsplit(url)
    host = parts.netloc.rsplit("@", 1)[-1]
    return urlunsplit((parts.scheme, host, parts.path, "", ""))


def read_source(root: Path) -> Source | None:
    """Describe the version of the scanned code, when it is a Git repository."""
    commit = _git(root, "rev-parse", "HEAD")
    if commit is None:
        return None
    branch = _git(root, "symbolic-ref", "--short", "--quiet", "HEAD")
    branch = branch or next((os.environ[v] for v in _CI_BRANCHES if os.environ.get(v)), None)
    url = _git(root, "config", "--get", "remote.origin.url")
    return Source(clean_url(url) if url else None, branch, commit)


def scan(
    target: Path,
    engine: Engine = Engine.OPENGREP,
    rule_sets: Sequence[str] = (DEFAULT,),
    fetch: Fetch = download,
    step: Step = silent,
) -> Report:
    """Scan a directory or a file with the given rule sets.

    Fingerprints are relative to the scanned directory: always scan from the same project root.
    """
    if not target.exists():
        raise ReportError(f"Nothing to scan: {target} does not exist")
    root = target.resolve() if target.is_dir() else target.resolve().parent
    relative = "." if target.is_dir() else target.name
    names = list(dict.fromkeys(rule_sets))
    step("Preparing the rule sets")
    configs = [
        DEFAULT_REFERENCE if name == DEFAULT else str(fetch_rules(PINNED[name], fetch))
        for name in names
    ]

    started = datetime.now().astimezone()
    clock = time.monotonic()
    step(f"Scanning with {engine.value}")
    document = _run_engine(engine, configs, root, relative)
    duration = round(time.monotonic() - clock, 1)

    local = _strip_local_prefixes(document)
    report = parse_semgrep(document, root)
    findings = tuple(
        replace(f, rule=replace(f.rule, rule_set=local.get(f.rule.id, _fallback_set(names))))
        for f in report.findings
    )
    described = replace(
        report.scan,
        started_at=started.isoformat(timespec="seconds"),
        duration_seconds=duration,
        tool=Tool(engine.value, report.scan.tool.version),
        errors=tuple(_clean_message(error) for error in report.scan.errors),
        rule_sets=tuple(describe(name) for name in names),
    )
    return replace(report, scan=described, source=read_source(root), findings=findings)


def _fallback_set(names: Sequence[str]) -> str | None:
    """Set of a rule without local prefix: the Registry one, or the only one in use."""
    if DEFAULT in names:
        return DEFAULT
    return names[0] if len(names) == 1 else None
