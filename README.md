# copper-cli

`copper`, or **[Cu]pel**: runs SAST and dependency scans, reads their reports, gates pipelines and uploads the findings.

## Development

Requires Python 3.12+ and [uv](https://docs.astral.sh/uv/).

```bash
uv sync
uv run pytest
uv run ruff check src tests
uv run mypy
```

### Versioning

The version in `pyproject.toml` follows [SemVer](https://semver.org/) and changes with every commit that changes the tool. Commits follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/): `fix` raises the patch number, `feat` and breaking changes raise the minor number while the version is `0.y.z`. From `1.0.0`, a breaking change raises the major number. Use `uv version --bump <major|minor|patch>`, which also updates the lockfile.

### Report format

The native JSON report is described in [docs/datamodel.md](docs/datamodel.md) (in French), with a commented example. Detected secrets are masked in it.

### Finding fingerprints

A fingerprint identifies a finding from one scan to the next. It is built from the rule identifier, the file path and the matched lines, ignoring indentation, repeated spaces and blank lines. Line numbers are not used. Identical matches in one file are numbered from top to bottom.

A finding is considered new when the matched lines are edited, or when the file is renamed or moved. Removing one of several identical matches shifts the numbering of those below it.

Semgrep OSS does not include the matched code in its reports, so it has to be read from the scanned sources. Without them, findings get no fingerprint.

### Display

On a terminal, `copper`, `copper --help`, `copper sast` and `copper sca` show the logo, `copper show` a one-line header, help messages are coloured and a spinner names the running step. None of this appears in a pipe, in a file or when `CI` is set. `NO_COLOR` removes the colours, and `-q` silences `sast` and `sca`.

## 1. copper show

Summarises a code (SAST) report (Semgrep JSON, SARIF 2.1.0 or native `copper`) or a dependency (SCA) report (Grype JSON or `depscan.findings.json` from dep-scan 7). The format is detected from the content. It replaces the former `visu-semgrep` and `visu-semgrep-ci` scripts.

```bash
uv run copper show report.json                 # Severity summary
uv run copper show -a results.sarif            # Every section
uv run copper show -a -F markdown report.json >> "$GITHUB_STEP_SUMMARY"
uv run copper show report.json -a -F text -o summary.txt
```

| Option | Effect |
|---|---|
| `-a`, `--all` | Every section, with the latest OWASP edition only |
| `-l`, `--languages` | Impacted languages and technologies |
| `-O`, `--owasp`, `--owasp-2025` | OWASP Top 10:2025 (latest edition) |
| `--owasp-2021`, `--owasp-2017` | An older edition, as reported by the scanner |
| `--owasp-all` | Every edition in one table |
| `-c`, `--cwe` | CWE weaknesses, and how many findings are in the CWE Top 25 (2026) |
| `-f`, `--files` | Files with vulnerabilities |
| `-C`, `--vuln-class` | Vulnerability classes (Semgrep) |
| `-d`, `--direct` | Vulnerable direct dependencies (SCA) |
| `--source` | Project directory, for the direct dependencies of a raw report |
| `-p`, `--packages` | Vulnerable packages, and how many vulnerabilities have a fixed version (SCA) |
| `-k`, `--kev` | Known exploited vulnerabilities (CISA KEV), with their EPSS probability (SCA) |
| `-V`, `--verbose` | Also show empty sections and notes without information, hidden by default |
| `-F`, `--format` | `console` (default), `text` or `markdown` |
| `-o`, `--output` | Write to a file instead of the console |

When a scanner gives no 2025 category, it is computed from the CWE, using the [OWASP mapping](https://top10.owasp.org/2025). Without a usable CWE, the closest 2025 category of an older one is used. Older categories are kept. A note under the 2025 table tells when other editions are reported.

Suppressed findings (`nosemgrep`, SARIF suppressions) are not counted; their number is shown apart. The command exits with 0 on success and 2 when the report cannot be read.

### 1.1. Dependency reports

Reports written by [`copper sca`](#5-copper-sca) and raw Grype or dep-scan reports are accepted. Only the sections that apply are shown: languages (ecosystems), CWE, direct dependencies, packages and exploited vulnerabilities. A dep-scan report carries no EPSS or KEV data. Vulnerabilities ignored by Grype rules or VEX are counted as suppressed. An unknown severity counts as Medium, and Negligible as Info.

A raw report does not say which packages are direct dependencies: add `--source <project>`. A `copper sca` report already knows.

## 2. copper gate

Checks a code or dependency report (same formats as `copper show`) against limits on High and Critical findings. Suppressed findings are not counted.

```bash
uv run copper gate report.json --max-high 5                                    # Warns only
uv run copper gate report.json --max-high 5 --enforce                          # Blocks
uv run copper gate report.json --max-high-percent 20 --min-high 3 --enforce
```

| Option | Effect |
|---|---|
| `--max-high` | Exceeded when there are more findings than this number |
| `--max-high-percent` | Exceeded when their share of all findings is above this percentage |
| `--min-high` | Applies the percentage only from this number of findings |
| `--max-kev` | Exceeded when there are more known exploited vulnerabilities (CISA KEV) than this number. Grype reports only |
| `--enforce` | Makes an exceeded limit block the pipeline |

At least one of `--max-high`, `--max-high-percent` or `--max-kev` is required. When several are given, exceeding any one fails the gate. `--max-kev` on a report without exploitation data is an error, so that missing data never passes.

| Exit code | Meaning |
|---|---|
| 0 | Within the limits, or exceeded without `--enforce` |
| 1 | Blocked: a limit is exceeded and `--enforce` is set |
| 2 | Unreadable report or invalid options |

A report with scan errors may be incomplete: they are listed as a warning and do not change the result.

### 2.1. Break-glass

To deliver despite an exceeded limit, for instance an urgent fix, set `COPPER_BREAK_GLASS` to the **reason**:

```bash
COPPER_BREAK_GLASS="Hotfix for the login outage, ticket 123" uv run copper gate report.json --max-high 0 --enforce
```

The gate still lists the exceeded limits, prints the reason and exits with 0. An empty value does nothing. Only an exceeded limit is bypassed: an unreadable report or invalid options still exit with 2.

- Set it where only maintainers can, never in a file of the repository, and remove it after use.
- It does not protect against someone who can change the pipeline itself: restrict who can, with code review on the CI files.
- The trace is the job log. Nothing is recorded by `copper upload`.


## 3. copper normalize

Completes a report and writes it in the native format. It is meant for reports written by hand or by an agent, and also converts Semgrep and SARIF reports.

```bash
uv run copper normalize audit.json --source path/to/code -o audit.json
```

It computes fingerprints from the sources, adds missing OWASP 2025 categories and masks secrets. The sources must be in the state that was audited. Without `--source`, no fingerprint is computed.

## 4. copper sast

Scans a project with [Opengrep](https://github.com/opengrep/opengrep) (default) or [Semgrep](https://semgrep.dev/docs/getting-started/) and writes the report. It replaces the former `semgrep-custom` script. The engine must be installed and on `PATH`; `copper` does not install it and does not fall back to the other one.

```bash
uv run copper sast                                             # Current directory, Opengrep, p/default
uv run copper sast path/to/project -e semgrep
uv run copper sast -r default -r patched-codes -r gitlab
uv run copper sast -F sarif -o results.sarif -q
```

| Option | Effect |
|---|---|
| `target` | Directory or file to scan, the current directory by default |
| `-e`, `--engine` | `opengrep` (default) or `semgrep` |
| `-r`, `--rules` | Rule set, repeatable. `default` is used when none is given, and is not added once one is |
| `-F`, `--format` | `json` (default, the [native format](docs/datamodel.md)) or `sarif` |
| `-o`, `--output` | Report file, `copper-sast-report.json` or `copper-sast-report.sarif` by default |
| `-q`, `--quiet` | Print nothing on success |

The command exits with 0 when the scan ran, whatever it found, and 2 when it failed, in which case no report is written. Use `copper gate` to block a pipeline. Scan errors (a rule or a file that cannot be parsed, a timeout) are kept in the report.

Fingerprints depend on file paths relative to the target: always scan from the same project root.

SARIF output is meant for other tools and does not carry everything: rule sets, source version, scanned paths and recommendations are only in the JSON report.

### 4.1. Rule sets

| Name | Content | Licence |
|---|---|---|
| `default` | The `p/default` pack of the Semgrep Registry, fetched by the engine, not versioned | [Semgrep Rules License](https://semgrep.dev/legal/rules-license) |
| `patched-codes` | [patched-codes/semgrep-rules](https://github.com/patched-codes/semgrep-rules), not maintained since July 2024 | MIT |
| `gitlab` | [GitLab sast-rules](https://gitlab.com/gitlab-org/security-products/sast-rules) v2.10.3, without `rules/gitlab` (Enterprise licence) | Depends on the rule: MIT, LGPL, Commons Clause |

Third-party rules are not part of this repository. They are downloaded on first use from a pinned commit, checked against a pinned SHA-256 digest and cached in `$XDG_CACHE_HOME/copper-rules` (`~/.cache/copper-rules` by default). Their identifiers start with the name of the set, for instance `gitlab.<id>`.

A broken rule makes Opengrep fail the whole scan, so it is removed by name (`removed` in the pins). Today: `csharp_crypto_rule-CertificateValidationDisabled` of `patched-codes`.

Semgrep is run with its metrics and version check turned off.

### 4.2. Updating the rule sets

The pins are in [src/copper/rulesets.py](src/copper/rulesets.py). `default` needs no update.

1. Find the new commit:

   ```bash
   git ls-remote https://github.com/patched-codes/semgrep-rules.git HEAD
   git ls-remote --tags https://gitlab.com/gitlab-org/security-products/sast-rules.git
   ```

   For an annotated GitLab tag, take the line ending in `^{}`.
2. Review the changes between the two commits (`/compare/OLD...NEW` on GitHub, `/-/compare/OLD...NEW` on GitLab), including licences: a new folder with restrictive terms must be added to `excluded`.
3. Replace `_PATCHED_COMMIT` or `_GITLAB_COMMIT`. The download address follows. Empty `removed` if the broken rules were fixed upstream.
4. Run `uv run copper sast -r <set>`. It stops and prints the digest it got. Put that value in `digest`. The digest only guarantees that later downloads match what you reviewed.
5. Run the scan again, then `uv run pytest`.

If Opengrep fails on a new invalid rule, its message names it: add it to `removed`. Rule changes can add, remove or rename findings. A renamed rule gives new fingerprints.

## 5. copper sca

Lists the dependencies of a project (CycloneDX SBOM) and looks for their vulnerabilities. The tools must be installed and on `PATH`.

```bash
uv run copper sca path/to/project                              # Syft, then Grype
uv run copper sca path/to/project --sbom cdxgen -e depscan
uv run copper sca path/to/project -F sarif -o sca.sarif -q
uv run copper show -a copper-sca-report.json
```

| Option | Effect |
|---|---|
| `target` | Project directory, the current one by default |
| `--sbom` | `syft` (default) or `cdxgen` |
| `-e`, `--engine` | `grype` (default) or `depscan` (7.x) |
| `-F`, `--format` | `json` (default, native format) or `sarif` |
| `-o`, `--output` | Report, `copper-sca-report.<format>` by default |
| `--sbom-output` | SBOM, `copper-sbom.cdx.json` by default |
| `--install-deps` | Lets cdxgen run the package managers and build tools of the project |
| `--grype-config` | Grype configuration you trust, for its ignore rules |
| `-q`, `--quiet` | Print nothing on success |

Exit codes are those of `copper sast`. Use `copper gate` to block a pipeline.

- Syft only reads files. cdxgen is a larger program that may start tools: without `--install-deps`, `copper` sets `CDXGEN_SECURE_MODE=true`, which keeps it away from the build tools of the project. Use `@cdxgen/cdxgen` 13.12.1 or later, and an isolated container for code you do not trust: for a Go project it still runs `go list`, which downloads modules. Only use `--install-deps` on code you trust.
- Syft is asked for npm development dependencies too (`SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES` to change it).
- Syft does not resolve builds: from a `pom.xml` or an unlocked `requirements.txt` it only lists direct dependencies. Scan built artefacts, or lock the dependencies. It also misses libraries copied into the code, which cdxgen can detect.
- The tools run outside the project, so their configuration files in it are ignored. **The `.grype.yaml` of the project is not read**: it could choose the vulnerability database. To apply ignore rules, give a file you trust with `--grype-config`; what it ignores stays in the report as suppressed.
- dep-scan analyses the SBOM, not the sources: no reachability analysis.

**Direct dependencies** are read from `package.json` (with `package-lock.json` for the exact version), `requirements*.txt` and `pyproject.toml`. For other ecosystems the answer is unknown. A library copied into the code is not declared, so it is not counted as direct.

SARIF output does not carry everything, and only direct dependencies point at a file.

## 6. copper upload

Records a report through a tracking API or directly in MongoDB, and follows each finding of a project from one scan to the next: new, still open, fixed, reopened. It accepts the same formats as `copper show` and replaces the former `sast-parser` script. The rules are described in [docs/suivi.md](docs/suivi.md) (in French).

Direct MongoDB access is an optional extra: `uv sync --extra mongodb` in this repository, or `copper-cli[mongodb]` when installing the package.

```bash
export COPPER_MONGODB_URI="mongodb://localhost:27017"
uv run copper sast path/to/project -o report.json
uv run copper upload report.json --project my-app --source path/to/project
```

| Option | Effect |
|---|---|
| `--project` | Project name, or `COPPER_PROJECT`: letters (French accents allowed), digits, `.`, `_`, `-` |
| `--source` | Project root: closes the findings of deleted files (code), or marks direct dependencies (raw SCA report) |
| `--sbom` | CycloneDX SBOM of a dependency report: records the list of dependencies |
| `--branch` | Branch of the scan, when the report does not name it or names it wrongly |
| `--track-branch` | Makes this branch the tracked one |
| `--require` | Fails when no destination is configured |

The destination comes from the environment only, so that credentials never show in process lists or pipeline logs. Set one of the two:

| Destination | Variables |
|---|---|
| Tracking API, preferred | `COPPER_API_URL`, `COPPER_API_TOKEN` (project API key) |
| MongoDB, for local or cluster use | `COPPER_MONGODB_URI`, optionally `COPPER_MONGODB_DATABASE` (`copper` by default) |

Without any, nothing is uploaded and the command exits with 0. It exits with 2 when the upload fails or when both are set. Uploading the same report twice changes nothing.

The API is not written yet: [docs/api/openapi.json](docs/api/openapi.json) is its contract. The client requires HTTPS (HTTP on `localhost` only) and does not follow redirects. With the API, a project must exist before the first upload and `--track-branch` is refused: both are managed in the web application. With MongoDB, the project is created on first upload.

A project follows **one branch**, the first one uploaded. Scans of other branches are stored and compared, without changing the findings. Use a second project to follow a second branch.

The database holds whole reports, including the matched code. Restrict its access accordingly.

Dependency reports (`copper sca`, Grype or dep-scan) go to the same project, through either destination:

```bash
uv run copper sca path/to/project -o sca.json --sbom-output sbom.cdx.json
uv run copper upload sca.json --project my-app --sbom sbom.cdx.json
```

Send the JSON reports, not SARIF. Only native `copper` reports are recognised when uploaded twice.

### 6.1. Try it locally

```bash
docker run -d --name copper-mongo -p 127.0.0.1:27017:27017 mongo:8
COPPER_TEST_MONGODB_URI="mongodb://localhost:27017" uv run pytest tests/test_upload.py tests/test_upload_sca.py
```

This test writes in a temporary database and drops it. The container has no authentication: keep it on `127.0.0.1`.

## 7. Docker images

Two images, built from [dockerfiles/Dockerfile](dockerfiles/Dockerfile):

| Target | Contains | Commands |
|---|---|---|
| `sast` | `copper`, Opengrep, Git | `copper sast` and every command reading reports |
| `sca` | `copper`, Syft, Grype, Git | `copper sca` and every command reading reports |

Semgrep, cdxgen and dep-scan are not included. The signatures of Opengrep, Syft and Grype are verified with cosign during the build, which needs network access. Base images are pinned by digest; the copper images themselves are not signed.

```bash
docker build -f dockerfiles/Dockerfile --target sast -t copper-sast:dev .
docker build -f dockerfiles/Dockerfile --target sca -t copper-sca:dev .
```

Run them on a project mounted on `/src`, as yourself so that the reports can be written there:

```bash
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD:/src" copper-sast:dev copper sast
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD:/src" -v copper-cache:/var/cache/copper copper-sca:dev copper sca
```

By default the images run as user 1001. Rules and the Grype vulnerability database are downloaded at run time into `/var/cache/copper`: mount it to keep them between runs. Git only trusts repositories under `/src`, `/__w` (GitHub Actions) and `/builds` (GitLab CI); elsewhere, reports carry no branch nor commit.

### 7.1. Published images

The [Publish images](.github/workflows/publish-images.yml) workflow tests the code, then pushes `ghcr.io/<owner>/copper-sast` and `ghcr.io/<owner>/copper-sca`, for `linux/amd64` only. The tag of an image is the version in `pyproject.toml`; there is no `latest`. The summary of the run gives each image with its digest: pin that digest in pipelines.

It runs when a `vX.Y.Z` tag matching that version is pushed:

```bash
git tag v1.0.0
git push origin v1.0.0
```

It can also be started by hand (Actions tab, *Run workflow*) once it is on the default branch. On a branch, such a run only tests; started on a tag, it publishes again and overwrites the image tag.

The packages of a private repository are private. To pull them from the pipeline of another repository, add that repository in the settings of each package, under *Manage Actions access*.

### 7.2. Update the pinned versions

Change the versions at the top of the stages of the Dockerfile, then run `dockerfiles/verify-pins.sh`. It needs docker, cosign, curl, openssl and python3; it verifies the signatures and prints the digests and signing identities to copy. Dependabot proposes new digests of the base images and new versions of the actions used by the workflow.

## 8. CI pipelines

Templates for GitHub Actions, GitLab CI and Jenkins are in [templates](templates). Their setup, the access to the images and the break-glass are described in [docs/ci.md](docs/ci.md) (in French). Only the GitHub Actions one has been run.
