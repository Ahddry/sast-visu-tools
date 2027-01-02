"""Command line interface."""

import argparse
import json
import os
import secrets
import sys
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import replace
from http.client import HTTPException
from pathlib import Path
from typing import TYPE_CHECKING

from copper.api_client import ApiClient
from copper.gate import BREAK_GLASS, GateResult, Thresholds, break_glass_reason, evaluate
from copper.jsontools import ReportError
from copper.loader import is_dependency_report, lists_scanned_files, load_any, load_report
from copper.manifests import mark_direct
from copper.model import report_to_dict
from copper.normalize import normalise_report
from copper.render import Format, render
from copper.rulesets import CHOICES, DEFAULT
from copper.sarif_export import report_to_sarif, sca_to_sarif
from copper.sast_scan import Engine, scan
from copper.sbom import read_components
from copper.sca import ScaReport, sca_to_dict
from copper.sca_scan import SbomTool, ScaEngine, scan_dependencies
from copper.summary import Detail, notices
from copper.ui import print_help, show_header, spinner, warn
from copper.upload import Options, Store, Summary, project_name, upload, upload_dependencies

if TYPE_CHECKING:
    from _typeshed import SupportsWrite

_DETAIL_FLAGS = {
    Detail.TECHNOLOGIES: ("-l --languages", "impacted languages and technologies"),
    Detail.OWASP: ("-O --owasp --owasp-2025", "OWASP Top 10, latest edition"),
    Detail.OWASP_2021: ("--owasp-2021", "OWASP Top 10:2021"),
    Detail.OWASP_2017: ("--owasp-2017", "OWASP Top 10:2017"),
    Detail.OWASP_ALL: ("--owasp-all", "every OWASP edition in one table"),
    Detail.CWE: ("-c --cwe", "CWE weaknesses"),
    Detail.FILES: ("-f --files", "files with vulnerabilities"),
    Detail.CLASSES: ("-C --vuln-class", "vulnerability classes (Semgrep)"),
    Detail.DIRECT: ("-d --direct", "vulnerable direct dependencies (SCA)"),
    Detail.PACKAGES: ("-p --packages", "vulnerable packages (SCA)"),
    Detail.EXPLOITED: ("-k --kev", "known exploited vulnerabilities (SCA)"),
}
# Older editions are only shown when asked for.
_NOT_IN_ALL = {Detail.OWASP_2021, Detail.OWASP_2017, Detail.OWASP_ALL}


class _Parser(argparse.ArgumentParser):
    """Parser whose help is coloured, under the logo for the main one."""

    def format_help(self) -> str:
        """Plain help: Python 3.14 would colour it in its own way."""
        vars(self)["color"] = False
        return super().format_help()

    def print_help(self, file: "SupportsWrite[str] | None" = None) -> None:
        """Print the help, decorated on a terminal."""
        if file is not None:
            super().print_help(file)
            return
        if self.prog == "copper":
            show_header(sys.stdout)
        print_help(self.format_help(), sys.stdout)


def build_parser() -> argparse.ArgumentParser:
    """Declare the commands and their options."""
    parser = _Parser(prog="copper", description="Run, read and track SAST and SCA scans.")
    commands = parser.add_subparsers(dest="command", required=True)
    show = commands.add_parser("show", help="summarise a SAST or SCA report")
    show.add_argument("report", type=Path)
    show.add_argument("-a", "--all", action="store_true", help="every section, latest OWASP only")
    for detail, (flags, text) in _DETAIL_FLAGS.items():
        show.add_argument(*flags.split(), dest=detail.value, action="store_true", help=text)
    show.add_argument(
        "-V", "--verbose", action="store_true", help="also show empty sections and notes"
    )
    show.add_argument("-F", "--format", type=Format, choices=list(Format), default=Format.CONSOLE)
    show.add_argument("-o", "--output", type=Path, help="write to this file instead of the console")

    show.add_argument(
        "--source", type=Path, help="project directory, to find direct dependencies of raw reports"
    )

    gate = commands.add_parser(
        "gate", help="check a SAST or SCA report against High and Critical limits"
    )
    gate.add_argument("report", type=Path)
    gate.add_argument("--max-high", type=int, help="exceeded above this number of findings")
    gate.add_argument("--max-high-percent", type=float, help="exceeded above this share")
    gate.add_argument(
        "--min-high", type=int, help="apply the percentage only from this number of findings"
    )
    gate.add_argument(
        "--max-kev", type=int, help="known exploited vulnerabilities allowed (SCA only)"
    )
    gate.add_argument("--enforce", action="store_true", help="exit with 1 when a limit is exceeded")
    gate.epilog = f"To bypass an exceeded limit, set {BREAK_GLASS} to the reason."

    normalize = commands.add_parser(
        "normalize", help="complete a report and write it in the native format"
    )
    normalize.add_argument("report", type=Path)
    normalize.add_argument("--source", type=Path, help="directory of the audited code")
    normalize.add_argument("-o", "--output", type=Path, help="may be the report itself")

    scanning = commands.add_parser("sast", help="scan code with Opengrep or Semgrep")
    scanning.add_argument("target", nargs="?", type=Path, default=Path("."))
    scanning.add_argument(
        "-e", "--engine", type=Engine, choices=list(Engine), default=Engine.OPENGREP
    )
    scanning.add_argument(
        "-r",
        "--rules",
        action="append",
        choices=CHOICES,
        help=f"rule set, repeatable; '{DEFAULT}' alone when not given",
    )
    scanning.add_argument("-F", "--format", choices=("json", "sarif"), default="json")
    scanning.add_argument("-o", "--output", type=Path, help="default: copper-sast-report.<format>")
    scanning.add_argument("-q", "--quiet", action="store_true", help="print nothing on success")

    uploading = commands.add_parser(
        "upload",
        help="record a report in the tracking database",
        description="Destination: COPPER_API_URL and COPPER_API_TOKEN, or COPPER_MONGODB_URI.",
    )
    uploading.add_argument("report", type=Path)
    uploading.add_argument("--project", help="default: $COPPER_PROJECT")
    uploading.add_argument(
        "--source",
        type=Path,
        help="project directory, to detect deleted files or direct dependencies",
    )
    uploading.add_argument("--sbom", type=Path, help="CycloneDX SBOM of a dependency report")
    uploading.add_argument("--branch", help="override the branch written in the report")
    uploading.add_argument(
        "--track-branch", action="store_true", help="make this branch the tracked one"
    )
    uploading.add_argument(
        "--require", action="store_true", help="fail when no destination is configured"
    )

    dependencies = commands.add_parser(
        "sca", help="list the dependencies (SBOM) of a project and their vulnerabilities"
    )
    dependencies.add_argument("target", nargs="?", type=Path, default=Path("."))
    dependencies.add_argument(
        "--sbom", type=SbomTool, choices=list(SbomTool), default=SbomTool.SYFT
    )
    dependencies.add_argument(
        "-e", "--engine", type=ScaEngine, choices=list(ScaEngine), default=ScaEngine.GRYPE
    )
    dependencies.add_argument("-F", "--format", choices=("json", "sarif"), default="json")
    dependencies.add_argument(
        "-o", "--output", type=Path, help="default: copper-sca-report.<format>"
    )
    dependencies.add_argument("--sbom-output", type=Path, default=Path("copper-sbom.cdx.json"))
    dependencies.add_argument(
        "--install-deps",
        action="store_true",
        help="let cdxgen run package managers and build tools on the project",
    )
    dependencies.add_argument(
        "--grype-config",
        type=Path,
        help="trusted Grype configuration; the one of the project is never read",
    )
    dependencies.add_argument("-q", "--quiet", action="store_true", help="print nothing on success")
    return parser


def _show(args: argparse.Namespace) -> int:
    """Print or save the summary of a report."""
    details = [d for d in Detail if getattr(args, d.value) or (args.all and d not in _NOT_IN_ALL)]
    colour = args.output is None and sys.stdout.isatty() and "NO_COLOR" not in os.environ
    report = load_any(args.report)
    if args.source is not None and isinstance(report, ScaReport):
        if not args.source.is_dir():
            raise ReportError(f"--source is not a directory: {args.source}")
        report = mark_direct(report, args.source)
    show_header(sys.stderr, compact=True)
    text = render(report, details, args.format, colour, args.verbose)
    if args.output is None:
        sys.stdout.write(text)
    elif args.output.resolve() == args.report.resolve():
        raise ReportError("--output would overwrite the report being read")
    else:
        args.output.write_text(text, encoding="utf-8")
        print(f"Summary saved to {args.output}", file=sys.stderr)
    return 0


def _print_gate(result: GateResult, enforce: bool, bypass: str | None) -> None:
    """Explain the decision, one line per limit."""
    print(
        f"Gate: {result.high} High or Critical findings out of {result.total} "
        f"({result.percent:.1f}%)."
    )
    for check in result.checks:
        print(f"  {'PASS' if check.passed else 'FAIL'} {check.detail}")
    if result.passed:
        print("Result: passed.")
        if bypass:
            print(f"{BREAK_GLASS} is set but not needed: remove it.")
    elif enforce and bypass:
        print("Result: failed, BYPASSED by break-glass.")
        print(f"Break-glass reason: {bypass}")
    elif enforce:
        print("Result: failed, blocking.")
    else:
        print("Result: failed, not blocking (use --enforce to block).")


def _gate(args: argparse.Namespace) -> int:
    """Check the limits and tell the pipeline whether to stop."""
    thresholds = Thresholds(args.max_high, args.max_high_percent, args.min_high, args.max_kev)
    report = load_any(args.report)
    result = evaluate(report, thresholds)
    bypass = break_glass_reason(os.environ)
    _print_gate(result, args.enforce, bypass)
    for notice in notices(report):
        print(notice, file=sys.stderr)
    return 1 if args.enforce and not result.passed and not bypass else 0


def _write(path: Path, document: dict[str, object]) -> None:
    """Write a JSON document, replacing the file only once it is fully written."""
    text = json.dumps(document, indent=4, ensure_ascii=False) + "\n"
    # The scanned project may be the current directory: an unpredictable name, created
    # exclusively, never follows a link committed there.
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def _sast(args: argparse.Namespace) -> int:
    """Scan, save the report and summarise it. Findings do not change the exit code."""
    if not args.quiet:
        show_header(sys.stderr)
    with spinner(args.quiet) as step:
        report = scan(args.target, args.engine, args.rules or [DEFAULT], step=step)
    output = args.output or Path(f"copper-sast-report.{args.format}")
    _write(output, report_to_sarif(report) if args.format == "sarif" else report_to_dict(report))
    if not args.quiet:
        colour = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        sys.stdout.write(render(report, [], Format.CONSOLE, colour))
        print(f"Report saved to {output}")
    return 0


def _sca(args: argparse.Namespace) -> int:
    """Analyse the dependencies, save the SBOM and the report, and summarise."""
    output = args.output or Path(f"copper-sca-report.{args.format}")
    if output.resolve() == args.sbom_output.resolve():
        raise ReportError("--output and --sbom-output name the same file")
    if not args.quiet:
        show_header(sys.stderr)
    with spinner(args.quiet) as step:
        report, sbom = scan_dependencies(
            args.target, args.sbom, args.engine, args.install_deps, step, args.grype_config
        )
    _write(args.sbom_output, sbom)
    _write(output, sca_to_sarif(report) if args.format == "sarif" else sca_to_dict(report))
    if not args.quiet:
        colour = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        sys.stdout.write(render(report, [], Format.CONSOLE, colour))
        print(f"Report saved to {output}, SBOM to {args.sbom_output}")
    return 0


def _normalize(args: argparse.Namespace) -> int:
    """Write the completed report, replacing the file only once it is fully written."""
    if args.source is not None and not args.source.is_dir():
        raise ReportError(f"--source is not a directory: {args.source}")
    report, changes = normalise_report(load_report(args.report, args.source), args.source)
    if args.output is None:
        print(json.dumps(report_to_dict(report), indent=4, ensure_ascii=False))
    else:
        _write(args.output, report_to_dict(report))
    print(
        f"{len(report.findings)} findings: {changes.fingerprinted} with a fingerprint, "
        f"{changes.without_fingerprint} without, {changes.categorised} OWASP categories added, "
        f"{changes.masked} secrets masked.",
        file=sys.stderr,
    )
    return 0


@contextmanager
def open_store(uri: str, database: str | None) -> Iterator[Store]:
    """Connect to MongoDB. Its driver is an optional dependency."""
    try:
        from copper.mongo import DEFAULT_DATABASE, MongoStore
    except ImportError as error:
        raise ReportError("MongoDB support is missing: install 'copper-cli[mongodb]'") from error
    store = MongoStore(uri, database or DEFAULT_DATABASE)
    try:
        yield store
    finally:
        store.close()


def _print_upload(summary: Summary, project: str, added: bool) -> None:
    """Explain what an upload did."""
    if not added:
        print(f"Report already uploaded to '{project}': nothing changed.")
    counts = (
        f"{summary.new} new, {summary.reopened} reopened, {summary.still_open} still open, "
        f"{summary.fixed} {'fixed' if summary.tracked else 'absent'}"
    )
    if summary.tracked:
        print(f"Project '{project}': {counts}.")
    else:
        why = "not the tracked branch" if summary.reason == "branch" else "older than the last scan"
        print(f"Project '{project}': recorded without changing findings ({why}).")
        print(f"Compared with the tracked state: {counts}.")
    if summary.untracked:
        print(f"{summary.untracked} findings without fingerprint are not followed.")


def _upload(args: argparse.Namespace) -> int:
    """Send a report to the API or to the database, whichever is configured."""
    url = os.environ.get("COPPER_API_URL")
    uri = os.environ.get("COPPER_MONGODB_URI")
    if url and uri:
        raise ReportError("Two destinations: set COPPER_API_URL or COPPER_MONGODB_URI, not both")
    if not url and not uri:
        if args.require:
            raise ReportError("No destination: set COPPER_API_URL or COPPER_MONGODB_URI")
        print("No destination configured (COPPER_API_URL, COPPER_MONGODB_URI): nothing uploaded.")
        return 0
    project = args.project or os.environ.get("COPPER_PROJECT")
    if not project:
        raise ReportError("No project: use --project or set COPPER_PROJECT")
    project = project_name(project)
    options = Options(
        project=project,
        branch=args.branch,
        track_branch=args.track_branch,
        source=args.source,
    )
    with spinner() as step:
        step("Uploading the report")
        summary, added = _send(args, url, uri, options)
    _print_upload(summary, project, added)
    return 0


def _send(
    args: argparse.Namespace, url: str | None, uri: str | None, options: Options
) -> tuple[Summary, bool]:
    """Send a code or dependency report to the configured destination."""
    if is_dependency_report(args.report):
        return _upload_dependencies(args, url, uri, options)
    if args.sbom is not None:
        raise ReportError("--sbom only applies to dependency reports")
    options = replace(options, files_listed=lists_scanned_files(args.report))
    report = load_report(args.report, args.source)
    if url:
        client = ApiClient(url, os.environ.get("COPPER_API_TOKEN", ""))
        return client.upload(report, options)
    with open_store(str(uri), os.environ.get("COPPER_MONGODB_DATABASE")) as store:
        return upload(store, report, options)


def _upload_dependencies(
    args: argparse.Namespace, url: str | None, uri: str | None, options: Options
) -> tuple[Summary, bool]:
    """Send a dependency report and its SBOM to the API or to the database."""
    report = load_any(args.report)
    if not isinstance(report, ScaReport):
        raise ReportError(f"{args.report}: not a dependency report")
    if args.source is not None:
        if not args.source.is_dir():
            raise ReportError(f"--source is not a directory: {args.source}")
        report = mark_direct(report, args.source)
    components = None if args.sbom is None else read_components(args.sbom)
    options = replace(options, source=None)
    if url:
        client = ApiClient(url, os.environ.get("COPPER_API_TOKEN", ""))
        return client.upload_dependencies(report, options, components)
    with open_store(str(uri), os.environ.get("COPPER_MONGODB_DATABASE")) as store:
        return upload_dependencies(store, report, options, components)


def main(argv: Sequence[str] | None = None) -> int:
    """Run a command. Exit codes: 0 success, 1 blocked by the gate, 2 unusable input."""
    argv = sys.argv[1:] if argv is None else argv
    parser = build_parser()
    if not argv:
        parser.print_help()
        return 2
    args = parser.parse_args(argv)
    try:
        commands = {"show": _show, "gate": _gate, "normalize": _normalize, "sast": _sast}
        commands["upload"] = _upload
        commands["sca"] = _sca
        return commands[args.command](args)
    except (ValueError, OSError, RecursionError, OverflowError, HTTPException) as error:
        warn(str(error) or type(error).__name__)
        return 2


if __name__ == "__main__":
    sys.exit(main())
