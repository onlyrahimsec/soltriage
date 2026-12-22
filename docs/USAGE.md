# Using SolTriage

## 1. Install

You need **Python 3.9 or newer**. SolTriage itself has no dependencies.

```bash
pip install https://github.com/onlyrahimsec/soltriage/archive/refs/heads/main.zip
soltriage --version
```

> **Windows:** if PowerShell says `soltriage` is not recognized, pip installed it in a folder that is not on PATH (pip prints a WARNING with that folder). Use `python -m soltriage ...` instead; it works the same everywhere.

Then choose how the engines run. You only need one of these.

**Option A: Docker (recommended, works the same on Windows, macOS and Linux)**

1. Install Docker Desktop and start it.
2. Download the two engine images once (a few GB):

```bash
soltriage setup --pull
```

**Option B: local install**

```bash
pipx install slither-analyzer
pipx install mythril
pipx inject --force mythril "setuptools<80"
```

Keep them in separate environments, as [pipx](https://pipx.pypa.io) does: Slither 0.11 and Mythril 0.24 need different
versions of the same library, so one plain `pip install` cannot hold both.

Mythril is hard to install on Windows; use Docker there. You can also mix: Slither local, Mythril in Docker.

Check what is ready:

```bash
soltriage engines
```

## 2. Scan

```bash
soltriage scan contracts/                      # a folder, recursively
soltriage scan Token.sol Vault.sol             # single files
soltriage scan contracts/ -o reports/          # + report.html, results.json, results.sarif, report.md
soltriage scan contracts/ --pdf report.pdf     # PDF through Chrome or Edge
soltriage scan contracts/ --engines slither    # fast pass, Slither only
```

While it runs you see each engine finish per file. At the end you get a coverage table, the findings and a summary.

## 3. Read the results

| Word | Meaning |
|---|---|
| **ok** | The engine finished on that file and its output was read. It may have found nothing. |
| **FAILED** | The engine ran but failed, usually a compile error. The message is shown. |
| **PARTIAL** | Mythril used its whole time limit. What it found is kept, but there may be more. |
| **TIMEOUT** | The engine hit the time limit and was stopped. Nothing from it is used. |
| **n/a** | The engine is not installed and Docker cannot run it. |
| **confirmed** | Slither and Mythril both reported the same root cause in the same function. |
| **incomplete** | At least one file was not fully analysed by every engine. Not the same as "clean". |

Findings are ranked by severity, then by whether both engines agree, then by confidence.
Each finding shows the code, what every engine said, Mythril's transaction path when it has one, how to fix it, and
links to the Slither and SWC documentation.

## 4. Options

| Option | Default | What it does |
|---|---|---|
| `--engines` | `slither,mythril` | Which engines to run. |
| `--mode` | `auto` | `auto`: local install if found, else Docker. `docker` or `local` to force one. |
| `--mythril-timeout` | `120` | Mythril execution limit per file, in seconds. More time can find more. |
| `--mythril-tx` | `2` | How many transactions deep Mythril explores (1-3). |
| `--jobs` | `2` | Engine runs in parallel. Mythril uses about 1 GB of RAM per run. |
| `--solc` | from pragma | Force one compiler version for every file. |
| `--remap` | auto | Import remapping `PREFIX=PATH`, repeatable. |
| `--offline` | off | Never download compilers; use only the cache. |
| `--include-tests` | off | Also scan `test/`, `script/`, `*.t.sol`, `*.s.sol`. |
| `--include-deps` | off | Keep findings inside `node_modules/` and `lib/`. |
| `--show-info` | off | List informational findings in the terminal too. |
| `--fail-on` | `high` | Exit code 1 if a finding at or above this severity exists. `none` to disable. |
| `--slither-image`, `--mythril-image` | official images | Use other Docker images. |
| `--docker-platform` | | For example `linux/amd64` on Apple Silicon. |

## 5. Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan complete, nothing at or above `--fail-on`. |
| 1 | At least one finding at or above `--fail-on`. |
| 2 | Bad input (path not found, bad option). |
| 3 | No finding at or above `--fail-on`, but the scan was incomplete. |
| 130 | Interrupted with Ctrl+C. Running engines are stopped. |

## 6. Compilers

Every file is compiled with the **newest official solc release that satisfies its pragma** and the pragmas of the local
files it imports. `pragma solidity ^0.5.0;` gets 0.5.17, `^0.8.0` gets the newest 0.8 release, `0.8.30` gets exactly
0.8.30. The chosen version and the pragma are shown for every file.

Compilers are downloaded once from the official Solidity release list, checked against its SHA-256, and kept in
`~/.soltriage/solc/` (set `SOLTRIAGE_HOME` to move it). Docker engines use the Linux builds, mounted read-only into the
container. Download ahead of time with `soltriage setup --solc 0.8.30,0.4.26`.

## 7. Imports and remappings

SolTriage copies every `.sol` file under the scanned folder (including `node_modules/` and `lib/`, which are not
scanned themselves) so that imports resolve. Remappings come from `remappings.txt` and from `@scope` packages in
`node_modules/`. Add more with `--remap @openzeppelin/=lib/openzeppelin-contracts/`.

Scan the project folder, not a single file, when the file imports from outside its own folder.

## 8. Web UI

```bash
soltriage ui
```

Opens `http://127.0.0.1:8766/?t=<token>`. Upload files or a whole folder, or give a folder path on this computer, pick
the engines and limits, and watch each engine finish. Results show as the same HTML report, with downloads for HTML,
JSON, SARIF and Markdown. Use the browser's Print > Save as PDF on the report for a PDF.

## 9. GitHub code scanning

```yaml
# .github/workflows/soltriage.yml
name: soltriage
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-24.04
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install git+https://github.com/onlyrahimsec/soltriage slither-analyzer
      - run: soltriage scan contracts/ --engines slither --sarif soltriage.sarif --fail-on none
      - uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: soltriage.sarif }
```

## 10. Troubleshooting

- **"Docker is installed but not running"**: start Docker Desktop and wait until it says it is running.
- **FAILED with a compile error**: the file does not compile with the chosen compiler. Read the message. If it is an
  import problem, scan the project folder or add `--remap`.
- **PARTIAL or TIMEOUT for Mythril**: raise `--mythril-timeout`, or lower `--mythril-tx` to 1 for a quicker, shallower run.
- **No compiler matches the pragma**: official Linux builds start at 0.4.10. Pin a newer pragma or use `--solc`.
