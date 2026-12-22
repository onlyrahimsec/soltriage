# Benchmark: SmartBugs Curated

SolTriage 1.0.0 on [SmartBugs Curated](https://github.com/smartbugs/smartbugs-curated) (143 contracts, 207 labelled vulnerabilities, DASP categories). Run on 21 Dec 2026 on Linux with 2 CPU cores. Mythril alerts come from the full run (about 2 hours); Slither was re-run with the final 1.0.0 parser (its output does not depend on Mythril).

## How many labelled vulnerabilities were found

| Category | Labelled | Slither | Mythril | SolTriage (merged) | Confirmed by both |
|---|---:|---:|---:|---:|---:|
| Access control | 21 | 7 | 8 | 9 | 7 |
| Arithmetic | 23 | 0 | 15 | 15 | 0 |
| Bad randomness | 31 | 2 | 0 | 2 | 0 |
| Denial of service | 7 | 1 | 1 | 1 | 1 |
| Front running | 7 | 0 | 1 | 1 | 0 |
| Reentrancy | 32 | 30 | 20 | 31 | 20 |
| Short addresses | 1 | 0 | 0 | 0 | 0 |
| Time manipulation | 7 | 3 | 2 | 3 | 2 |
| Unchecked low-level calls | 75 | 67 | 44 | 67 | 46 |
| Other | 3 | 3 | 0 | 3 | 0 |
| **Total** | **207** | **113 (55%)** | **91 (44%)** | **132 (64%)** | **76 (37%)** |

## Noise and ranking

- The engines raised **2637 raw alerts**. After removing duplicates and merging alerts with the same root cause in the same function, SolTriage reported **1961 findings** (219 high, 222 medium, 307 low, 1213 informational).
- **Findings confirmed by both engines point at a labelled vulnerability 69% of the time (74 of 107)**, against 8% (51 of 641) for findings from one engine (high, medium and low only). This is why SolTriage ranks confirmed findings first.
- Unmatched findings are not all false positives: the labels cover the vulnerability each contract was collected for, not every issue in it.

## Engine coverage

| Engine | ok | partial | failed | timeout | other |
|---|---:|---:|---:|---:|---:|
| Slither | 139 | 0 | 4 | 0 | 0 |
| Mythril | 45 | 95 | 1 | 2 | 0 |

Partial: Mythril used its whole execution limit, so it may have found more with more time. Its findings are counted.

Runs that did not finish, reported as such and never as clean:

- `dataset/access_control/parity_wallet_bug_1.sol`: Slither: no official compiler build matches its pragma
- `dataset/access_control/parity_wallet_bug_1.sol`: Mythril: no official compiler build matches its pragma
- `dataset/reentrancy/reentrancy_bonus.sol`: Slither: the engine crashed on it (internal engine error)
- `dataset/reentrancy/reentrancy_cross_function.sol`: Slither: the engine crashed on it (internal engine error)
- `dataset/reentrancy/spank_chain_payment.sol`: Mythril: hit the hard time limit
- `dataset/unchecked_low_level_calls/0x663e4229142a27f00bafb5d087e1e730648314c3.sol`: Mythril: hit the hard time limit
- `dataset/unchecked_low_level_calls/0x89c1b3807d4c67df034fffb62f3509561218d30b.sol`: Slither: the engine crashed on it (internal engine error)

## Method

- Compiler: newest official solc release matching each file's pragma, chosen automatically.
- Mythril: 60 s execution limit per file, 2 transactions deep. More time finds more; this run favours a realistic laptop budget.
- Engines: slither 0.11.6, mythril 0.24.8.
- A vulnerability is caught when an alert of the same DASP category hits one of its labelled lines in the same file. Slither alerts that name a whole function count with all of its lines, as Slither reports them.
- A merged SolTriage finding counts with every line its alerts point at, so a confirmed finding can match a label that the Mythril alert alone, on a neighbouring line of the same function, did not.
- Labels are exact lines. Several categories (bad randomness especially) label the line where a seed is created, while the engines flag the line where it is used, which is why those counts are low.
- Reproduce: `benchmarks/run_smartbugs.sh` (see the script header).
