# Security

## Reporting a problem in SolTriage

Please email **onlyrahimsec@gmail.com** with the details and a way to reproduce it. Do not open a public issue for
security problems. You will get a reply within a few days.

## How SolTriage protects the machine it runs on

SolTriage runs third-party analysis engines on code you may not trust. It is built so that a scan cannot change
your files or reach the network on its own:

- **No shell.** Every engine and Docker call is an argument list (`subprocess` without `shell=True`), so file names
  cannot inject commands.
- **Private copy.** Engines never see your folder. SolTriage copies the `.sol` files (and `remappings.txt`) into a
  private temporary folder, runs the engines there, and deletes it afterwards.
- **No network in containers.** Docker engines run with `--network none`. The compiler folder is mounted read-only.
- **Verified compilers.** Compilers come from the official Solidity release list. Each download is checked against the
  SHA-256 in that list before it is used; a mismatch is refused.
- **Hard time limits.** Every engine run has a time limit. On timeout the process is killed, and a Docker container
  is stopped by name (killing the Docker client alone would leave it running).
- **Honest failures.** An engine that fails or times out is reported as failed. SolTriage never turns a failed run
  into "no vulnerabilities".
- **Local web UI.** `soltriage ui` listens on 127.0.0.1 only, requires a random token that is printed in the terminal,
  checks the Host and Origin headers (blocks DNS rebinding and cross-site requests), and serves pages with a strict
  Content-Security-Policy. Uploaded files get sanitised names inside a private temp folder and are deleted after the scan.

## Scope

Scan only code you own or are allowed to test. SolTriage suggests findings; it does not prove a contract is safe.
