"""Generate the SBOM of a project and look for vulnerabilities in it."""

import shutil
import subprocess
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import datetime
from enum import StrEnum
from pathlib import Path

from copper.adapters.depscan import parse_depscan
from copper.adapters.grype import parse_grype
from copper.jsontools import ReportError, as_object, load_json, optional_str
from copper.manifests import mark_direct
from copper.model import ScanError, Tool
from copper.sast_scan import Step, read_source, silent, tool_environment
from copper.sca import ScaReport


class SbomTool(StrEnum):
    """Supported SBOM generators."""

    SYFT = "syft"
    CDXGEN = "cdxgen"


class ScaEngine(StrEnum):
    """Supported vulnerability scanners."""

    GRYPE = "grype"
    DEPSCAN = "depscan"


def sbom_command(
    tool: SbomTool, executable: str, project: Path, output: Path, install_deps: bool
) -> list[str]:
    """Command line generating a CycloneDX SBOM."""
    if tool is SbomTool.SYFT:
        return [executable, "scan", f"dir:{project}", "-o", f"cyclonedx-json={output}", "--quiet"]
    install = "--install-deps" if install_deps else "--no-install-deps"
    return [executable, install, "-o", str(output), str(project)]


def engine_command(
    engine: ScaEngine, executable: str, sbom: Path, output: Path, config: Path | None = None
) -> list[str]:
    """Command line looking for the vulnerabilities of an SBOM."""
    if engine is ScaEngine.GRYPE:
        command = [executable, f"sbom:{sbom}", "-o", "json", "--file", str(output), "--quiet"]
        return command if config is None else [*command, "--config", str(config)]
    return [
        executable,
        "scan",
        "--target-kind",
        "bom",
        "--no-vuln-table",
        "--reports-dir",
        str(output),
        str(sbom),
    ]


def _find(name: str, option: str) -> str:
    """Path of a tool, which copper does not install."""
    executable = shutil.which(name)
    if executable is None:
        raise ReportError(f"{name} is not installed (or choose another one with {option})")
    return executable


def _run(
    name: str, command: Sequence[str], workdir: Path, settings: Mapping[str, str] | None = None
) -> None:
    """Run a tool outside the project, so that its configuration files are not picked up."""
    environment = {
        "SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES": "true",
        **tool_environment(),
        "SYFT_CHECK_FOR_APP_UPDATE": "false",
        "GRYPE_CHECK_FOR_APP_UPDATE": "false",
        **(settings or {}),
    }
    # The command is a fixed list of arguments, without any shell.
    done = subprocess.run(  # noqa: S603
        command, cwd=workdir, env=environment, capture_output=True, text=True
    )
    if done.returncode != 0:
        detail = (done.stderr or done.stdout).strip()[-2000:] or "no error message"
        raise ReportError(f"{name} failed with code {done.returncode}: {detail}")


def _tool_version(sbom: dict[str, object], name: str) -> str | None:
    """Version of the generator, as written in the SBOM."""
    metadata = sbom.get("metadata")
    tools = metadata.get("tools") if isinstance(metadata, dict) else None
    entries = tools.get("components") if isinstance(tools, dict) else tools
    for entry in entries if isinstance(entries, list) else []:
        if isinstance(entry, dict) and entry.get("name") == name:
            return optional_str(entry.get("version"))
    return None


def scan_dependencies(
    target: Path,
    sbom_tool: SbomTool = SbomTool.SYFT,
    engine: ScaEngine = ScaEngine.GRYPE,
    install_deps: bool = False,
    step: Step = silent,
    grype_config: Path | None = None,
) -> tuple[ScaReport, dict[str, object]]:
    """Analyse a project directory. Return the report and the CycloneDX SBOM behind it."""
    if not target.is_dir():
        raise ReportError(f"Nothing to analyse: {target} is not a directory")
    if install_deps and sbom_tool is not SbomTool.CDXGEN:
        raise ReportError("--install-deps only applies to --sbom cdxgen")
    if grype_config is not None:
        if engine is not ScaEngine.GRYPE:
            raise ReportError("--grype-config only applies to --engine grype")
        if not grype_config.is_file():
            raise ReportError(f"--grype-config is not a file: {grype_config}")
    project = target.resolve()
    generator = _find(sbom_tool.value, "--sbom")
    scanner = _find(engine.value, "--engine")
    # Never the .grype.yaml of the project: it could choose the vulnerability database.
    # What a trusted configuration ignores stays in the report, as suppressed.
    config = None if grype_config is None else grype_config.resolve()

    started = datetime.now().astimezone()
    clock = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="copper-") as temporary:
        workdir = Path(temporary)
        sbom_path = workdir / "bom.cdx.json"
        command = sbom_command(sbom_tool, generator, project, sbom_path, install_deps)
        step(f"Listing the dependencies with {sbom_tool.value}")
        # Keeps cdxgen away from the build tools of the project, even if the caller's
        # environment asks for them.
        secure = sbom_tool is SbomTool.CDXGEN and not install_deps
        settings = {"CDXGEN_SECURE_MODE": "true"} if secure else None
        _run(sbom_tool.value, command, workdir, settings)
        if not sbom_path.is_file():
            raise ReportError(f"{sbom_tool.value} wrote no SBOM")
        sbom = as_object(load_json(sbom_path), "SBOM")
        if sbom.get("bomFormat") != "CycloneDX":
            raise ReportError(f"{sbom_tool.value} did not write a CycloneDX SBOM")

        grype = engine is ScaEngine.GRYPE
        output = workdir / ("grype.json" if grype else "reports")
        step(f"Looking for vulnerabilities with {engine.value}")
        _run(engine.value, engine_command(engine, scanner, sbom_path, output, config), workdir)
        found = [output] if output.is_file() else sorted(output.rglob("depscan.findings.json"))
        if len(found) != 1:
            raise ReportError(f"{engine.value} wrote no usable report")
        document = as_object(load_json(found[0]), "SCA report")
        report = parse_grype(document) if grype else parse_depscan(document)

    errors = report.scan.errors
    if not sbom.get("components"):
        errors = (ScanError("The SBOM lists no component: nothing was checked.", "warn"),)
    scan = replace(
        report.scan,
        started_at=started.isoformat(timespec="seconds"),
        duration_seconds=round(time.monotonic() - clock, 1),
        tool=Tool(engine.value, report.scan.tool.version),
        scanned_paths=(),
        errors=errors,
    )
    report = replace(
        report,
        scan=scan,
        sbom_tool=Tool(sbom_tool.value, _tool_version(sbom, sbom_tool.value)),
        source=read_source(project),
    )
    return mark_direct(report, project), sbom
