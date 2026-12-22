<p align="center">
  <img src="docs/images/logo.png" alt="Rahimsec logo" width="90">
</p>

<h1 align="center">SolTriage</h1>
<p align="center"><b>Slither + Mythril, one triaged report.</b><br>
Runs both engines on your Solidity code with the right compiler for every file, merges what they find,
ranks what both agree on first, and never calls a file clean when an engine did not finish.</p>

<p align="center">
  <img alt="version" src="https://img.shields.io/badge/version-1.0.0-afff00?labelColor=000">
  <img alt="python" src="https://img.shields.io/badge/python-3.9%2B-afff00?labelColor=000">
  <img alt="dependencies" src="https://img.shields.io/badge/dependencies-none-afff00?labelColor=000">
  <img alt="license" src="https://img.shields.io/badge/license-MIT-afff00?labelColor=000">
  <a href="https://github.com/onlyrahimsec/soltriage/actions/workflows/tests.yml"><img alt="tests" src="https://github.com/onlyrahimsec/soltriage/actions/workflows/tests.yml/badge.svg"></a>
</p>

<p align="center">
  <a href="docs/SolTriage_Beginner_Guide.pdf"><b>Beginner's guide (PDF, step by step)</b></a> ·
  <a href="#install-and-run-in-5-minutes">Install</a> ·
  <a href="docs/USAGE.md">Full usage</a> ·
  <a href="benchmarks/RESULTS.md">Benchmark</a> ·
  <a href="docs/SolTriage_Sample_Report.pdf">Sample report (PDF)</a> ·
  <a href="CHANGELOG.md">Changelog</a>
</p>

<p align="center">
  <img src="docs/images/report.png" alt="SolTriage report summary for the example contracts" width="80%"><br>
  <sub>The report for the example contracts: findings ranked by severity, then by whether both engines agree.</sub>
</p>

> **Authorized testing only.** Scan code you own or are allowed to test. SolTriage suggests findings; a person confirms them.

---

## Why I built this

**The problem.** A first automated pass on a smart contract usually means running Slither (fast, static analysis)
and Mythril (slower, symbolic execution). Each prints its own list in its own format, with duplicates, style notes and
different severity scales, and the same bug often shows up three times. Worse, when an engine fails, many wrappers show
an empty result, and an empty result reads as "safe". My own first version of this tool did exactly that: it reported
**"No Vulnerabilities Detected"** for a contract that did not even compile.

**The idea.** Compile every file with the compiler its pragma asks for, run both engines, merge alerts that describe
the same root cause in the same function, and put the findings both engines agree on at the top. If an engine fails on
a file, say so everywhere: in the terminal, in every report and in the exit code.

**Where I stand honestly.** [SmartBugs](https://github.com/smartbugs/smartbugs) already runs 30 analysis tools in a
uniform way and is the right choice for research at scale. SolTriage is smaller and aimed at a tester's daily work:
one command, one ranked list, one report you can hand over. The analysis itself is Slither's and Mythril's; SolTriage's
own part is compiler selection, triage, honest coverage and reporting.

**About the code.** I am a penetration tester, not a software developer. The idea, the requirements, the safety rules
and the hands-on testing are mine. The code was written with AI assistance, which is why it has 62 automated tests, a
CI job that runs the real engines, and a public benchmark.

## What it does

```mermaid
flowchart LR
  A[".sol files or a folder"] --> B["Pick solc per file<br/>from its pragma"]
  B --> C["Slither<br/>static analysis"]
  B --> D["Mythril<br/>symbolic execution"]
  C --> E["Triage<br/>dedupe · merge same root cause · confirm"]
  D --> E
  E --> F["Report<br/>terminal · HTML · PDF · JSON · SARIF · Markdown"]
```

1. **Collect.** Finds the `.sol` files (recursively; skips `node_modules`, `lib`, tests and scripts unless asked).
2. **Compile right.** Picks the newest official solc release that satisfies each file's pragma and its local imports,
   downloads it once and checks its SHA-256.
3. **Run.** Slither and Mythril run on a private copy of the code, locally or in Docker without network access, with
   hard time limits.
4. **Triage.** Removes duplicates, merges alerts with the same root cause in the same function, and marks a finding
   **confirmed** when both engines report it. Ranking: severity, then confirmed, then confidence.
5. **Report.** Every finding shows the code, what each engine said, Mythril's transaction path (for example
   `deposit() -> withdraw()`), how to fix it, and links to the Slither and SWC documentation.

| Status | Meaning |
|---|---|
| `ok` | The engine finished on this file and its output was read. It may have found nothing. |
| `FAILED` | The engine ran but failed, usually a compile error. The compiler message is shown. |
| `PARTIAL` | Mythril used its whole time limit. What it found is kept, but there may be more. |
| `TIMEOUT` | The engine hit its time limit and was stopped. Nothing from it is used. |
| `n/a` | The engine is not installed and Docker cannot run it. |
| **incomplete** | At least one file was not fully analysed by every engine. Not the same as clean. |

<p align="center">
  <img src="docs/images/finding.png" alt="One finding confirmed by both engines" width="80%"><br>
  <sub>One finding, two engines: Slither's <code>suicidal</code> and Mythril's SWC-106 merged into one confirmed finding.</sub>
</p>

## Benchmark

On [SmartBugs Curated](https://github.com/smartbugs/smartbugs-curated) (143 labelled vulnerable contracts),
with a 60-second Mythril budget per file:

| | Slither | Mythril | SolTriage (both, merged) | Confirmed by both |
|---|---:|---:|---:|---:|
| Labelled vulnerabilities caught (of 207) | 113 (55%) | 91 (44%) | **132 (64%)** | 76 (37%) |

2637 raw engine alerts became 1961 findings. **Findings confirmed by both engines pointed at a labelled vulnerability 69% of the time (74 of 107), against 8% (51 of 641) for single-engine findings**, which is why confirmed findings are ranked first.

Mythril used its whole 60 seconds on 95 of the 143 contracts, so a longer budget may find more.

Full table, method and caveats: [benchmarks/RESULTS.md](benchmarks/RESULTS.md). Reproduce it with
`bash benchmarks/run_smartbugs.sh`.

## Challenges I faced, and how I overcame them

1. **Engines fail quietly.** On a compile error Slither writes no JSON at all, and with `--json -` it prints nothing
   either. So SolTriage writes Slither's JSON to a file, reads the compiler message from stderr, and treats missing
   output as a failure, never as "no findings".
2. **The right compiler for each file.** Pragmas like `^0.4.24`, `>=0.6.0 <0.8.0` or `0.8.30` need different compilers.
   SolTriage resolves the range itself, downloads official builds with a SHA-256 check, and keeps them in the same
   layout Mythril's compiler library uses, so both engines compile with the same binary.
3. **The engines disagree on where a bug is.** Slither points at whole functions, Mythril at one line, and Mythril
   sometimes points into compiler-generated code (`#utility.yul`). A small source index maps every line to its
   function, so alerts about the same root cause in the same function land in one finding.
4. **Timeouts that leave containers running.** Killing `docker run` does not stop the container. Every container gets a
   unique name and is killed by name on timeout or Ctrl+C. A stand-in Docker CLI in the tests checks exactly that.
5. **Testing without the engines.** Unit tests replay real Slither and Mythril outputs recorded on the examples; a
   separate CI job installs the real engines and scans the examples end to end.

## Who it is for

- **Pentesters and bug hunters** starting on Web3 targets who want a fast, honest first pass.
- **Auditors** who want one ranked list instead of two raw outputs, and a report they can hand over.
- **CTF players** working through Ethernaut-style or Damn Vulnerable DeFi-style challenges.
- **Developers** who want SARIF results in GitHub code scanning.

## What I have tested (and what I have not)

- **Tested:** 62 unit tests on Python 3.9 and 3.12; the real Slither 0.11.6 and Mythril 0.24.8 on the examples and on
  all 143 SmartBugs Curated contracts; Solidity 0.4.x to 0.8.x pragmas; the Docker code path with a stand-in Docker
  CLI (mounts, `--network none`, pulling, killing on timeout); the web UI in Chromium.
- **Before every release, by hand:** the official Docker images on Docker Desktop.
- **Not covered yet:** full Foundry/Hardhat builds (files are compiled one by one with remappings), Vyper, Solidity
  older than 0.4.10 (no official Linux builds), and Mythril runs deeper than 3 transactions.

## Install and run in 5 minutes

You need **Python 3.9+** and either **Docker Desktop** (recommended) or the engines installed locally
(see [docs/USAGE.md](docs/USAGE.md#1-install)).

```bash
pip install https://github.com/onlyrahimsec/soltriage/archive/refs/heads/main.zip
soltriage setup --pull          # one time: downloads the Slither and Mythril Docker images
soltriage engines               # shows what is ready
```

> **Windows:** if PowerShell says `soltriage` is not recognized, pip installed it in a folder that is not on PATH (pip prints a WARNING with that folder). Use `python -m soltriage ...` instead; it works the same everywhere.

Scan the examples that come with the repository:

```bash
git clone https://github.com/onlyrahimsec/soltriage && cd soltriage
soltriage scan examples/contracts -o reports/
```

You get the live progress, a coverage table, the ranked findings, and `reports/report.html`, `results.json`,
`results.sarif` and `report.md`. Add `--pdf report.pdf` for a PDF (needs Chrome or Edge).

<p align="center">
  <img src="docs/images/terminal.png" alt="SolTriage terminal output for the example contracts" width="85%"><br>
  <sub>A real run on the examples. <code>BrokenVault.sol</code> does not compile, so the scan says <b>incomplete</b> instead of clean.</sub>
</p>

Prefer a browser? Run `soltriage ui` and upload files or a folder.

<p align="center">
  <img src="docs/images/ui.png" alt="SolTriage web UI after a scan" width="80%"><br>
  <sub>The local web UI (127.0.0.1 only): pick files or a folder, watch each engine finish, read the report.</sub>
</p>

More options, exit codes, compilers, remappings and a GitHub code scanning workflow: [docs/USAGE.md](docs/USAGE.md).

## Safety by design

- No shell: engines and Docker get argument lists, so file names cannot inject commands.
- Engines only see a private copy of your `.sol` files, deleted after the scan.
- Docker engines run with `--network none`; the compiler folder is mounted read-only.
- Compiler downloads are checked against the official SHA-256 before use.
- Every run has a hard time limit; containers are killed by name.
- The web UI listens on 127.0.0.1 only, needs a random token, checks Host and Origin, and uses a strict CSP.

Details in [SECURITY.md](SECURITY.md).

## Limits and roadmap

- It suggests, a person decides. These engines miss business-logic, economic, oracle-manipulation and access-design
  flaws, and they report false positives.
- Files are compiled one by one. Projects that need a full framework build are scanned file by file with remappings.
- Mythril is slow by nature; a bigger time budget finds more.
- **Next:** Foundry/Hardhat build mode, baseline files to show only new findings between runs, a Bengali guide.

## Contributing

Run it on other contracts and tell me what it caught or missed, report confusing messages, or add a detector mapping.
See [CONTRIBUTING.md](CONTRIBUTING.md). To report a problem in SolTriage itself, see [SECURITY.md](SECURITY.md).

```bash
python -m unittest discover -s tests
```

## Author

**Md Rahim Rahman (Rahimsec)**, penetration tester, Bangladesh.
GitHub: [@onlyrahimsec](https://github.com/onlyrahimsec) · Portfolio: [onlyrahimsec.github.io](https://onlyrahimsec.github.io) ·
Built during the 90-day Career Crackerz challenge. Also by me: [NoiseDiff](https://github.com/onlyrahimsec/noisediff).

## License

MIT. Slither (AGPL-3.0) and Mythril (MIT) are separate programs that SolTriage runs; they are not included.
The embedded fonts (Poppins, Space Grotesk, Fira Code) are under the SIL Open Font License.
