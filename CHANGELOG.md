# Changelog

## 1.0.0 (2026-12-21)

A full rewrite of my earlier **Web3-Smart-Contract-Scanner** (April 2026), now called **SolTriage**.

### Why the rewrite

An audit of the old version found problems that a security tool cannot have:

- **Silent failures.** When an engine failed (for example a compile error), the scanner showed "No Vulnerabilities
  Detected". A contract that did not even compile was reported as clean.
- **Wrong compiler.** Every file was compiled with the same compiler, so a `pragma solidity ^0.5.0` contract failed in
  Slither, and that failure was then hidden by the problem above.
- **Shell commands built from file paths** (`shell=True`), timeouts that left Docker containers running, a folder scan
  that was not recursive although the README said it was, and README claims the code did not back up.

### What is new

- **Two engines, one triaged list.** Slither and Mythril alerts are de-duplicated, alerts with the same root cause in
  the same function are merged, and a finding reported by both engines is marked *confirmed* and ranked first.
- **Honest coverage.** Every file shows the status of every engine: ok, partial, failed, timeout or unavailable. Any failure
  makes the scan *incomplete*, in every report format and in the exit code.
- **Right compiler per file.** The newest official solc release that satisfies the file's pragma (and its local
  imports). Downloads are SHA-256 checked and cached.
- **Safer execution.** Argument lists only, a private copy of the code, containers with `--network none`, compilers
  mounted read-only, hard time limits, containers killed by name on timeout.
- **Reports:** terminal, branded HTML (print to PDF), PDF through Chrome/Edge, JSON, SARIF 2.1.0 for GitHub code
  scanning, Markdown. Each finding has the code, what each engine said, Mythril's transaction path, a fix and references.
- **Local web UI** like NoiseDiff: upload files or a folder, or give a path; live progress per file and engine.
- **CLI** with `scan`, `engines`, `setup` and `ui`, CI-friendly exit codes.
- **Benchmark** on SmartBugs Curated, with the script to reproduce it.
- **Tests:** unit tests replay real recorded engine outputs; a fake Docker CLI exercises the Docker code path; a CI job
  runs the real engines on the examples.

### Removed

- The Tkinter desktop GUI (replaced by the web UI) and the reportlab PDF (replaced by the HTML report and browser PDF).
