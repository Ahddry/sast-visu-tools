"""Find the dependencies a project declares itself, from its manifests.

SBOM graphs are incomplete (Syft gives no edge to npm development dependencies), so the
manifests are read directly. Only npm and Python are covered: for the rest it stays unknown.
"""

import os
import re
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path

from copper.jsontools import as_object, load_json
from copper.sca import Package, ScaFinding, ScaReport, package_key
from copper.ui import warn

# Installed or generated trees, whose manifests are not those of the project.
_SKIPPED = {"node_modules", "vendor", "venv", "dist", "build", "target", "__pycache__"}
_REQUIREMENT = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_NPM_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")


def _python_name(name: str) -> str:
    """Normalise a Python package name (PEP 503)."""
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclass(slots=True)
class Declared:
    """Direct dependencies of a project."""

    # Ecosystems for which at least one manifest was read.
    ecosystems: set[str] = field(default_factory=set)
    # Manifests by package name and resolved version, None when the version is unknown.
    packages: dict[tuple[str, str], dict[str | None, list[str]]] = field(default_factory=dict)

    # Ecosystems with an unreadable manifest: absence from the others proves nothing.
    incomplete: set[str] = field(default_factory=set)
    problems: list[str] = field(default_factory=list)

    def add(self, ecosystem: str, name: str, version: str | None, manifest: str) -> None:
        """Record one declaration."""
        self.ecosystems.add(ecosystem)
        versions = self.packages.setdefault((ecosystem, name.lower()), {})
        versions.setdefault(version, []).append(manifest)

    def lookup(self, package: Package) -> tuple[bool | None, tuple[str, ...]]:
        """Tell whether a package is a direct dependency, and where it is declared."""
        key = package_key(package)
        if key.startswith("pkg:npm/"):
            ecosystem, name = "npm", key.removeprefix("pkg:npm/")
        elif key.startswith("pkg:pypi/"):
            ecosystem, name = "pypi", _python_name(key.removeprefix("pkg:pypi/"))
        else:
            return None, ()
        if ecosystem not in self.ecosystems:
            return None, ()
        versions = self.packages.get((ecosystem, name), {})
        # Without a lock file any version of a declared package counts as direct.
        manifests = [*versions.get(package.version, []), *versions.get(None, [])]
        if not manifests and ecosystem in self.incomplete:
            return None, ()
        return bool(manifests), tuple(dict.fromkeys(manifests))


def _files(root: Path) -> Iterator[Path]:
    """Manifests of the project, outside installed and hidden folders."""
    for folder, folders, names in os.walk(root):
        folders[:] = sorted(d for d in folders if d not in _SKIPPED and not d.startswith("."))
        for name in sorted(names):
            requirements = name.startswith("requirements") and name.endswith(".txt")
            if name in ("package.json", "pyproject.toml") or requirements:
                path = Path(folder, name)
                if not path.is_symlink():
                    yield path


def _lock_versions(folder: Path) -> dict[str, str]:
    """Versions installed at the top level, from an npm lock file (version 2 or 3)."""
    lock = folder / "package-lock.json"
    if not lock.is_file() or lock.is_symlink():
        return {}
    packages = as_object(load_json(lock), str(lock)).get("packages")
    if not isinstance(packages, dict):
        return {}
    return {
        key.removeprefix("node_modules/"): entry["version"]
        for key, entry in packages.items()
        if key.startswith("node_modules/")
        and isinstance(entry, dict)
        and isinstance(entry.get("version"), str)
    }


def _read_npm(path: Path, manifest: str, declared: Declared) -> None:
    """Read one package.json."""
    data = as_object(load_json(path), str(path))
    try:
        versions = _lock_versions(path.parent)
    except (ValueError, OSError, RecursionError) as error:
        # Without the lock file, every version of a declared package counts as direct.
        declared.problems.append(f"Lock file of {manifest} skipped: {error}")
        versions = {}
    declared.ecosystems.add("npm")
    for section in _NPM_SECTIONS:
        entries = data.get(section)
        if not isinstance(entries, dict):
            continue
        for name, spec in entries.items():
            real = name
            # "alias": "npm:real-name@1.0" installs another package under this name.
            if isinstance(spec, str) and spec.startswith("npm:"):
                real = spec[4:].rsplit("@", 1)[0] or spec[4:]
            declared.add("npm", real, versions.get(name), manifest)


def _requirement_names(lines: object) -> Iterator[str]:
    """Package names of a list of requirement strings."""
    if isinstance(lines, list):
        for line in lines:
            if isinstance(line, str) and (match := _REQUIREMENT.match(line)):
                yield match[1]


def _pyproject_names(path: Path) -> Iterator[str]:
    """Dependencies of a pyproject.toml, standard or Poetry."""
    data: dict[str, object] = tomllib.loads(path.read_text("utf-8"))
    project = data.get("project")
    if isinstance(project, dict):
        yield from _requirement_names(project.get("dependencies"))
        optional = project.get("optional-dependencies")
        if isinstance(optional, dict):
            for group in optional.values():
                yield from _requirement_names(group)
    groups = data.get("dependency-groups")
    if isinstance(groups, dict):
        for group in groups.values():
            yield from _requirement_names(group)
    tool = data.get("tool")
    poetry = tool.get("poetry") if isinstance(tool, dict) else None
    if isinstance(poetry, dict):
        tables = [poetry.get("dependencies"), poetry.get("dev-dependencies")]
        extra = poetry.get("group")
        if isinstance(extra, dict):
            tables += [g.get("dependencies") for g in extra.values() if isinstance(g, dict)]
        for table in tables:
            if isinstance(table, dict):
                yield from (name for name in table if name != "python")


def read_declared(root: Path) -> Declared:
    """Gather the direct dependencies of a project."""
    declared = Declared()
    for path in _files(root):
        manifest = path.relative_to(root).as_posix()
        try:
            if path.name == "package.json":
                _read_npm(path, manifest, declared)
                continue
            if path.name == "pyproject.toml":
                names = list(_pyproject_names(path))
            else:
                names = list(_requirement_names(path.read_text("utf-8").splitlines()))
        except (ValueError, OSError, RecursionError) as error:
            # One broken file, such as a test fixture, must not lose the whole analysis.
            declared.problems.append(f"Manifest {manifest} skipped: {error}")
            declared.incomplete.add("npm" if path.name == "package.json" else "pypi")
            continue
        declared.ecosystems.add("pypi")
        for name in names:
            declared.add("pypi", _python_name(name), None, manifest)
    return declared


def mark_direct(report: ScaReport, root: Path) -> ScaReport:
    """Fill in, for each finding still unknown, whether its package is a direct dependency."""
    declared = read_declared(root)
    for problem in declared.problems:
        warn(problem)

    def marked(finding: ScaFinding) -> ScaFinding:
        """One finding with the answer of the manifests."""
        if finding.direct is not None:
            return finding
        direct, manifests = declared.lookup(finding.package)
        return replace(finding, direct=direct, manifests=manifests)

    return replace(report, findings=tuple(marked(f) for f in report.findings))
