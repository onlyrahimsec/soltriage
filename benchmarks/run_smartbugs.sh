#!/usr/bin/env bash
# Reproduce benchmarks/RESULTS.md: SolTriage on SmartBugs Curated.
# Needs SolTriage and both engines (local install or Docker). Takes about 1.5 hours on 2 CPU cores.
#   bash benchmarks/run_smartbugs.sh [mythril-seconds-per-file] [parallel-jobs]
set -euo pipefail
MT="${1:-60}"; JOBS="${2:-2}"
COMMIT=230e649123477eff332742a59a1c7cc6dc286cab   # dataset version used for RESULTS.md
WORK="${WORK:-./smartbugs-run}"
mkdir -p "$WORK"
if [ ! -d "$WORK/smartbugs-curated" ]; then
  git clone https://github.com/smartbugs/smartbugs-curated "$WORK/smartbugs-curated"
fi
git -C "$WORK/smartbugs-curated" checkout -q "$COMMIT"
SOLTRIAGE_DUMP_RAW="$WORK/raw_alerts.json" soltriage scan "$WORK/smartbugs-curated/dataset" \
  --mythril-timeout "$MT" --jobs "$JOBS" --fail-on none -q \
  --json "$WORK/results.json" --html "$WORK/report.html" || true
python benchmarks/score_smartbugs.py --dataset "$WORK/smartbugs-curated" \
  --raw "$WORK/raw_alerts.json" --results "$WORK/results.json" --out benchmarks
