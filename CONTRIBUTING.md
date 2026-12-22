# Contributing

Thanks for helping. SolTriage has no runtime dependencies, and the tests run without Slither, Mythril or Docker.

## Setup

```bash
git clone https://github.com/onlyrahimsec/soltriage
cd soltriage
python -m pip install -e .
python -m unittest discover -s tests -v
```

## How the tests work

- `tests/fixtures/outputs/` holds **real** Slither and Mythril outputs recorded on `examples/contracts/`.
- `tests/fakes/` has small stand-ins for `slither`, `myth` and `docker` that replay those outputs. The Docker stand-in
  maps bind mounts back to host paths, so the real Docker code path (arguments, mounts, `--network none`, killing a
  container on timeout) is tested without a Docker daemon.
- `tests/integration_engines.py` runs the real engines. CI runs it in a separate job; locally you need Slither and
  Mythril installed:

```bash
pipx install slither-analyzer      # separate environments: their dependencies conflict
pipx install mythril
pipx inject --force mythril "setuptools<80"
soltriage setup --for local --solc 0.8.39,0.8.30,0.5.17
python tests/integration_engines.py
```

To re-record the fixtures after an engine upgrade: `python tests/fixtures/record_fixtures.py`, then update any test
expectations that changed and note the new engine versions in `tests/fixtures/outputs/VERSIONS.txt`.

## Adding a Slither detector or Mythril SWC mapping

Edit `src/soltriage/knowledge.py`: map the check to a category and give it a short title in your own words. Categories
that describe the same root cause share a `FAMILY`, which is what lets alerts from both engines merge.

## Pull requests

- Keep zero runtime dependencies.
- Add or update a test for every behaviour change.
- Never let a failed engine run read as "clean": failures must stay visible in every report format.
