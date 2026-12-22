# Example contracts

Deliberately vulnerable contracts for trying SolTriage. **Do not deploy them.**

| File | Compiler | What is wrong |
|---|---|---|
| `VulnerableBank.sol` | `^0.8.0` | Reentrancy in `withdraw()`, unchecked `send()`, unprotected `selfdestruct` |
| `LegacyWallet.sol` | `^0.5.0` | `tx.origin` authorization, integer overflow (no checked math before 0.8), anyone can sweep the Ether |
| `Lottery.sol` | `^0.8.0` | Randomness from block values, logic that depends on `block.timestamp` |
| `SafeVault.sol` | `0.8.30` | The fixed bank: state change before the call, plus a reentrancy lock |
| `BrokenVault.sol` | `^0.8.20` | Does not compile on purpose, to show an honest failure instead of "no vulnerabilities" |

```bash
soltriage scan examples/contracts -o reports/
```

Expected: four files fully analysed, `BrokenVault.sol` failed in both engines, so the scan is **incomplete**;
the reentrancy in `VulnerableBank.withdraw()` and the `selfdestruct` in `close()` are confirmed by both engines.
These contracts are adapted from the test contracts of my first version (Web3-Smart-Contract-Scanner).
