"""What SolTriage knows about findings: categories, how Slither checks and Mythril SWC IDs map onto them,
plain-English fixes, and references. The wording here is SolTriage's own; engines are only referenced by ID."""

SEVERITIES = ("high", "medium", "low", "info")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
CONF_RANK = {"high": 0, "medium": 1, "low": 2}

SLITHER_WIKI = "https://github.com/crytic/slither/wiki/Detector-Documentation"
SWC_URL = "https://swcregistry.io/docs/{}"

# category -> title, DASP class (used by the benchmark and reports), SWC IDs, fix advice
CATEGORIES = {
    "reentrancy": ("Reentrancy", "reentrancy", ["SWC-107"],
                   "Follow checks-effects-interactions: update state (for example, zero the balance) before the external "
                   "call, and add a reentrancy guard such as OpenZeppelin's ReentrancyGuard (nonReentrant). Prefer pull "
                   "payments over sending Ether in the middle of business logic."),
    "external-call": ("External call to a caller-chosen address", "reentrancy", ["SWC-107"],
                      "Treat the callee as hostile: finish all state changes before the call, limit what it can trigger, "
                      "and add a reentrancy guard on functions that move value."),
    "selfdestruct": ("Anyone can call selfdestruct", "access_control", ["SWC-106"],
                     "Remove selfdestruct, or restrict it to a trusted role (onlyOwner / AccessControl) behind a timelock. "
                     "Since the Cancun upgrade it no longer deletes code (except in the creation transaction) but it still "
                     "sends the whole balance away."),
    "ether-withdrawal": ("Ether can be sent to an arbitrary address", "access_control", ["SWC-105"],
                         "Check that the caller is allowed to receive the funds (ownership or a recorded balance) and send "
                         "only the amount they are entitled to."),
    "token-theft": ("Tokens can be moved from arbitrary accounts", "access_control", [],
                    "Never let callers pick the `from` address of transferFrom; use msg.sender, or verify a signed permit "
                    "that belongs to `from`."),
    "access-control": ("Missing access control", "access_control", ["SWC-105", "SWC-106"],
                       "Protect sensitive functions (initialize, upgrade, owner setters, mint) with modifiers such as onlyOwner "
                       "or AccessControl roles, and lock initializers with OpenZeppelin's Initializable."),
    "tx-origin": ("Authorization with tx.origin", "access_control", ["SWC-115"],
                  "Use msg.sender for authorization. With tx.origin, any contract the owner interacts with can act as the owner."),
    "delegatecall": ("Delegatecall to an untrusted target", "access_control", ["SWC-112"],
                     "Only delegatecall fixed, trusted implementation addresses and never let callers choose the target or "
                     "the calldata."),
    "arbitrary-write": ("Write to an arbitrary storage slot", "access_control", ["SWC-124"],
                        "Bounds-check array indexes and lengths, and never let user input pick a raw storage slot."),
    "unchecked-call": ("Return value of a low-level call is not checked", "unchecked_low_level_calls", ["SWC-104"],
                       "Check the result of call/send (`(bool ok, ) = ...; require(ok);`) or use OpenZeppelin "
                       "Address.sendValue, and handle the failure path on purpose."),
    "unchecked-token-transfer": ("Token transfer result ignored", "unchecked_low_level_calls", ["SWC-104"],
                                 "Use OpenZeppelin SafeERC20 (safeTransfer / safeTransferFrom) so tokens that return false "
                                 "or nothing are handled."),
    "unused-return": ("Return value of an external call ignored", "unchecked_low_level_calls", ["SWC-104"],
                      "Store and check the return value, or document why it can be ignored."),
    "arithmetic": ("Integer overflow or underflow", "arithmetic", ["SWC-101"],
                   "Compile with Solidity 0.8 or later (checked arithmetic by default) or use SafeMath on older compilers, "
                   "and review every unchecked { } block."),
    "precision": ("Precision loss in arithmetic", "arithmetic", [],
                  "Multiply before dividing, and use a fixed-point math library for ratios."),
    "weak-randomness": ("Predictable randomness", "bad_randomness", ["SWC-120"],
                        "Do not derive randomness from block values (timestamp, blockhash, prevrandao). Use a verifiable "
                        "source such as Chainlink VRF, or a commit-reveal scheme."),
    "timestamp": ("Logic depends on the block timestamp", "time_manipulation", ["SWC-116"],
                  "Avoid block.timestamp in strict comparisons and never as randomness; allow a tolerance of several seconds."),
    "front-running": ("Transaction-order dependence (front-running)", "front_running", ["SWC-114"],
                      "Make the outcome independent of transaction order: commit-reveal, slippage limits (min amount out) "
                      "or deadlines."),
    "dos": ("Denial of service through calls or loops", "denial_of_service", ["SWC-113", "SWC-128"],
            "Avoid external calls inside loops and loops over arrays that users can grow; use pull payments and pagination."),
    "locked-ether": ("Ether can be locked in the contract", "other", [],
                     "Add a way to withdraw Ether, or stop accepting it (remove payable)."),
    "strict-equality": ("Dangerous strict equality", "other", ["SWC-132"],
                        "Do not compare balances or values an attacker can influence with ==; use >= or <=. Ether can be "
                        "forced into any contract."),
    "assert-violation": ("Reachable assert or exception", "other", ["SWC-110"],
                         "assert() should guard invariants that can never fail. Use require() for input checks and fix the "
                         "logic that makes this assert reachable."),
    "requirement-violation": ("Requirement violation in a call", "other", ["SWC-123"],
                              "A call passes arguments that make the callee's require() fail; validate inputs before the call."),
    "arbitrary-jump": ("Jump to an arbitrary destination", "other", ["SWC-127"],
                       "Avoid function-type variables that users can influence, and review inline assembly jumps."),
    "uninitialized": ("Uninitialized variable or storage pointer", "other", ["SWC-109"],
                      "Initialize variables explicitly; on old compilers declare storage pointers explicitly."),
    "shadowing": ("Variable shadowing", "other", ["SWC-119"],
                  "Rename the shadowing variable so each name refers to one thing."),
    "hash-collision": ("Hash collision with abi.encodePacked", "other", ["SWC-133"],
                       "Use abi.encode instead of abi.encodePacked when hashing several dynamic values."),
    "rtlo": ("Right-to-left override character in source", "other", ["SWC-130"],
             "Remove the U+202E character; it can hide what the code really does."),
    "compiler": ("Compiler version issues", "other", ["SWC-102", "SWC-103"],
                 "Pin one recent, stable compiler version (for example `pragma solidity 0.8.30;`) and avoid versions with "
                 "known bugs."),
    "deprecated": ("Deprecated Solidity constructs", "other", ["SWC-111"],
                   "Replace deprecated constructs (suicide, sha3, throw, block.blockhash, ...) with their current equivalents."),
    "erc-interface": ("Token interface does not match the standard", "other", [],
                      "Match the ERC-20 / ERC-721 function signatures and return values exactly."),
    "upgradeability": ("Upgradeable contract risk", "access_control", [],
                       "Protect initializers and upgrade functions, and keep storage layouts compatible between versions."),
    "oracle": ("Oracle data used without checks", "other", [],
               "Check price freshness, confidence and the feed's status before using oracle data."),
    "missing-zero-check": ("Missing zero-address check", "other", [],
                           "Reject address(0) for addresses that receive funds or roles."),
    "missing-events": ("Missing events for critical changes", "other", [],
                       "Emit an event when ownership, roles or key parameters change, so off-chain monitoring can see it."),
    "low-level-call": ("Low-level call used", "other", [],
                       "Low-level calls skip type and existence checks; make sure the result is checked and the target trusted."),
    "assembly": ("Inline assembly used", "other", [], "Review inline assembly carefully; it skips the compiler's safety checks."),
    "code-quality": ("Code quality", "other", [], "Clean up to make the code easier to review."),
    "gas": ("Gas optimization", "other", [], "Optional: saves gas, not a security issue."),
    "other": ("Other issue", "other", [], "Review the engine's description and decide whether it applies."),
}

# Categories that describe the same root cause and should be merged when they hit the same function.
FAMILY = {"external-call": "reentrancy"}

# Slither check id -> (category, short title in SolTriage's words)
SLITHER = {
    "abiencoderv2-array": ("other", "Storage array with ABIEncoderV2 compiler bug"),
    "arbitrary-send-erc20": ("token-theft", "transferFrom uses an arbitrary `from`"),
    "arbitrary-send-erc20-permit": ("token-theft", "transferFrom with permit uses an arbitrary `from`"),
    "arbitrary-send-eth": ("ether-withdrawal", "Ether sent to an arbitrary address"),
    "array-by-reference": ("other", "Storage array modified through a memory copy"),
    "encode-packed-collision": ("hash-collision", "abi.encodePacked hash collision"),
    "incorrect-shift": ("other", "Shift arguments in the wrong order"),
    "msg-value-in-nonpayable": ("other", "msg.value used in a non-payable function"),
    "multiple-constructors": ("other", "Multiple constructor schemes"),
    "name-reused": ("other", "Contract name reused"),
    "protected-vars": ("access-control", "Protected variable written without its guard"),
    "public-mappings-nested": ("other", "Public nested mapping (compiler bug)"),
    "rtlo": ("rtlo", "Right-to-left override character"),
    "shadowing-state": ("shadowing", "State variable shadowing"),
    "suicidal": ("selfdestruct", "Anyone can destroy the contract"),
    "uninitialized-state": ("uninitialized", "Uninitialized state variable"),
    "uninitialized-storage": ("uninitialized", "Uninitialized storage pointer"),
    "unprotected-upgrade": ("upgradeability", "Unprotected upgradeable contract"),
    "controlled-array-length": ("arbitrary-write", "Array length set from user input"),
    "controlled-delegatecall": ("delegatecall", "Delegatecall to a user-controlled address"),
    "delegatecall-loop": ("delegatecall", "Payable delegatecall inside a loop"),
    "incorrect-exp": ("arithmetic", "Exponent written with ^ (XOR)"),
    "incorrect-return": ("other", "Assembly return stops execution early"),
    "msg-value-loop": ("dos", "msg.value used inside a loop"),
    "reentrancy-balance": ("reentrancy", "Reentrancy with balance check"),
    "reentrancy-eth": ("reentrancy", "Reentrancy that can steal Ether"),
    "return-leave": ("other", "Assembly return instead of leave"),
    "storage-array": ("other", "Signed storage integer array (compiler bug)"),
    "unchecked-transfer": ("unchecked-token-transfer", "Unchecked token transfer"),
    "weak-prng": ("weak-randomness", "Weak pseudo-random number"),
    "domain-separator-collision": ("other", "Function collides with DOMAIN_SEPARATOR"),
    "enum-conversion": ("other", "Dangerous enum conversion"),
    "erc20-interface": ("erc-interface", "Incorrect ERC-20 interface"),
    "erc721-interface": ("erc-interface", "Incorrect ERC-721 interface"),
    "incorrect-equality": ("strict-equality", "Dangerous strict equality"),
    "locked-ether": ("locked-ether", "Contract locks Ether"),
    "mapping-deletion": ("other", "Deleting a struct that contains a mapping"),
    "pyth-deprecated-functions": ("oracle", "Deprecated Pyth function"),
    "pyth-unchecked-confidence": ("oracle", "Pyth price confidence not checked"),
    "pyth-unchecked-publishtime": ("oracle", "Pyth publish time not checked"),
    "shadowing-abstract": ("shadowing", "State variable shadowing from an abstract contract"),
    "tautological-compare": ("code-quality", "Variable compared with itself"),
    "tautology": ("code-quality", "Tautology or contradiction"),
    "write-after-write": ("code-quality", "Variable written twice without being read"),
    "boolean-cst": ("code-quality", "Misused boolean constant"),
    "chronicle-unchecked-price": ("oracle", "Chronicle price not checked"),
    "constant-function-asm": ("other", "Constant function using assembly"),
    "constant-function-state": ("other", "Constant function changing state"),
    "divide-before-multiply": ("precision", "Divide before multiply"),
    "gelato-unprotected-randomness": ("weak-randomness", "Unprotected Gelato VRF callback"),
    "out-of-order-retryable": ("other", "Out-of-order retryable transactions"),
    "reentrancy-no-eth": ("reentrancy", "Reentrancy (state change after call)"),
    "reused-constructor": ("other", "Base constructor called twice"),
    "tx-origin": ("tx-origin", "Authorization with tx.origin"),
    "unchecked-lowlevel": ("unchecked-call", "Unchecked low-level call"),
    "unchecked-send": ("unchecked-call", "Unchecked send"),
    "uninitialized-local": ("uninitialized", "Uninitialized local variable"),
    "unused-return": ("unused-return", "Return value ignored"),
    "chainlink-feed-registry": ("oracle", "Chainlink feed registry used"),
    "incorrect-modifier": ("code-quality", "Modifier that can return the default value"),
    "optimism-deprecation": ("deprecated", "Deprecated Optimism predeploy"),
    "shadowing-builtin": ("shadowing", "Built-in symbol shadowing"),
    "shadowing-local": ("shadowing", "Local variable shadowing"),
    "uninitialized-fptr-cst": ("uninitialized", "Uninitialized function pointer in constructor"),
    "variable-scope": ("code-quality", "Variable used before declaration"),
    "void-cst": ("code-quality", "Constructor called but not implemented"),
    "calls-loop": ("dos", "External calls inside a loop"),
    "events-access": ("missing-events", "Missing event on access-control change"),
    "events-maths": ("missing-events", "Missing event on parameter change"),
    "incorrect-unary": ("code-quality", "Dangerous unary expression"),
    "missing-zero-check": ("missing-zero-check", "Missing zero-address check"),
    "reentrancy-benign": ("reentrancy", "Reentrancy (benign state change)"),
    "reentrancy-events": ("reentrancy", "Reentrancy (event emitted after call)"),
    "return-bomb": ("dos", "Return-data bomb from external call"),
    "timestamp": ("timestamp", "Block timestamp comparison"),
    "assembly": ("assembly", "Inline assembly"),
    "assert-state-change": ("code-quality", "assert() changes state"),
    "boolean-equal": ("code-quality", "Comparison to a boolean constant"),
    "cyclomatic-complexity": ("code-quality", "High cyclomatic complexity"),
    "deprecated-standards": ("deprecated", "Deprecated Solidity standard"),
    "erc20-indexed": ("code-quality", "ERC-20 event parameters not indexed"),
    "function-init-state": ("code-quality", "State initialized from a non-constant function"),
    "incorrect-using-for": ("code-quality", "Incorrect using-for statement"),
    "low-level-calls": ("low-level-call", "Low-level call"),
    "missing-inheritance": ("code-quality", "Missing inheritance"),
    "naming-convention": ("code-quality", "Naming convention not followed"),
    "pragma": ("compiler", "Several Solidity versions used"),
    "redundant-statements": ("code-quality", "Redundant statement"),
    "solc-version": ("compiler", "Compiler version with known issues"),
    "unimplemented-functions": ("code-quality", "Unimplemented functions"),
    "unindexed-event-address": ("code-quality", "Address event parameter not indexed"),
    "unused-state": ("code-quality", "Unused state variable"),
    "costly-loop": ("gas", "Costly operations inside a loop"),
    "dead-code": ("code-quality", "Dead code"),
    "reentrancy-unlimited-gas": ("reentrancy", "Reentrancy through transfer/send gas"),
    "too-many-digits": ("code-quality", "Too many digits in a literal"),
    "cache-array-length": ("gas", "Array length not cached in loop"),
    "constable-states": ("gas", "State variable could be constant"),
    "external-function": ("gas", "Public function could be external"),
    "immutable-states": ("gas", "State variable could be immutable"),
    "var-read-using-this": ("gas", "Variable read through `this`"),
}

# Slither wiki anchors (page section ids) for detectors whose anchor is not simply the check id.
SLITHER_ANCHORS = {  # generated from `slither --list-detectors-json` (Slither 0.11.6)
    "abiencoderv2-array": "storage-abiencoderv2-array", "arbitrary-send-erc20": "arbitrary-from-in-transferfrom",
    "arbitrary-send-erc20-permit": "arbitrary-from-in-transferfrom-used-with-permit",
    "arbitrary-send-eth": "functions-that-send-ether-to-arbitrary-destinations",
    "array-by-reference": "modifying-storage-array-by-value", "assembly": "assembly-usage",
    "boolean-cst": "misuse-of-a-boolean-constant", "boolean-equal": "boolean-equality",
    "calls-loop": "calls-inside-a-loop", "chainlink-feed-registry": "chainlink-feed-registry-usage",
    "constable-states": "state-variables-that-could-be-declared-constant",
    "constant-function-asm": "constant-functions-using-assembly-code",
    "constant-function-state": "constant-functions-changing-the-state",
    "controlled-array-length": "array-length-assignment", "costly-loop": "costly-operations-inside-a-loop",
    "delegatecall-loop": "payable-functions-using-delegatecall-inside-a-loop",
    "encode-packed-collision": "abi-encodePacked-collision", "enum-conversion": "dangerous-enum-conversion",
    "erc20-indexed": "unindexed-erc20-event-parameters", "erc20-interface": "incorrect-erc20-interface",
    "erc721-interface": "incorrect-erc721-interface", "events-access": "missing-events-access-control",
    "events-maths": "missing-events-arithmetic",
    "external-function": "public-function-that-could-be-declared-external",
    "function-init-state": "function-initializing-state",
    "immutable-states": "state-variables-that-could-be-declared-immutable",
    "incorrect-equality": "dangerous-strict-equalities", "incorrect-exp": "incorrect-exponentiation",
    "incorrect-return": "incorrect-return-in-assembly", "incorrect-shift": "incorrect-shift-in-assembly",
    "incorrect-unary": "dangerous-unary-expressions",
    "incorrect-using-for": "incorrect-usage-of-using-for-statement", "locked-ether": "contracts-that-lock-ether",
    "mapping-deletion": "deletion-on-mapping-containing-a-structure",
    "missing-zero-check": "missing-zero-address-validation", "msg-value-in-nonpayable": "msgvalue-in-nonpayable",
    "msg-value-loop": "msgvalue-inside-a-loop", "multiple-constructors": "multiple-constructor-schemes",
    "naming-convention": "conformance-to-solidity-naming-conventions",
    "optimism-deprecation": "optimism-deprecated-predeploy-or-function",
    "out-of-order-retryable": "out-of-order-retryable-transactions",
    "pragma": "different-pragma-directives-are-used", "protected-vars": "protected-variables",
    "public-mappings-nested": "public-mappings-with-nested-variables",
    "pyth-unchecked-confidence": "pyth-unchecked-confidence-level",
    "reentrancy-balance": "reentrancy-vulnerabilities", "reentrancy-benign": "reentrancy-vulnerabilities-3",
    "reentrancy-eth": "reentrancy-vulnerabilities-1", "reentrancy-events": "reentrancy-vulnerabilities-4",
    "reentrancy-no-eth": "reentrancy-vulnerabilities-2", "reentrancy-unlimited-gas": "reentrancy-vulnerabilities-5",
    "return-leave": "return-instead-of-leave-in-assembly", "reused-constructor": "reused-base-constructors",
    "rtlo": "right-to-left-override-character",
    "shadowing-abstract": "state-variable-shadowing-from-abstract-contracts",
    "shadowing-builtin": "builtin-symbol-shadowing", "shadowing-local": "local-variable-shadowing",
    "shadowing-state": "state-variable-shadowing", "solc-version": "incorrect-versions-of-solidity",
    "storage-array": "storage-signed-integer-array", "tautology": "tautology-or-contradiction",
    "timestamp": "block-timestamp", "tx-origin": "dangerous-usage-of-txorigin",
    "unchecked-lowlevel": "unchecked-low-level-calls",
    "unindexed-event-address": "unindexed-event-address-parameters",
    "uninitialized-fptr-cst": "uninitialized-function-pointers-in-constructors",
    "uninitialized-local": "uninitialized-local-variables", "uninitialized-state": "uninitialized-state-variables",
    "uninitialized-storage": "uninitialized-storage-variables",
    "unprotected-upgrade": "unprotected-upgradeable-contract", "unused-state": "unused-state-variable",
    "var-read-using-this": "public-variable-read-in-external-context",
    "variable-scope": "pre-declaration-usage-of-local-variables", "void-cst": "void-constructor",
    "weak-prng": "weak-PRNG",
}

# Mythril SWC id -> category
MYTHRIL_SWC = {
    "101": "arithmetic", "104": "unchecked-call", "105": "ether-withdrawal", "106": "selfdestruct", "107": "reentrancy",
    "110": "assert-violation", "112": "delegatecall", "113": "dos", "114": "front-running", "115": "tx-origin",
    "116": "timestamp", "120": "weak-randomness", "123": "requirement-violation", "124": "arbitrary-write",
    "127": "arbitrary-jump", "128": "dos", "132": "strict-equality",
}


def slither_category(check):
    return SLITHER.get(check, ("other", None))[0]


def slither_title(check):
    t = SLITHER.get(check, (None, None))[1]
    return t or check.replace("-", " ").capitalize()


def slither_url(check):
    if check not in SLITHER:
        return SLITHER_WIKI
    return f"{SLITHER_WIKI}#{SLITHER_ANCHORS.get(check, check)}"


def mythril_category(swc, title=""):
    swc = str(swc or "").replace("SWC-", "")
    if swc == "107" and "user-supplied address" in (title or "").lower():
        return "external-call"
    return MYTHRIL_SWC.get(swc, "other")


def family(category):
    return FAMILY.get(category, category)


def category_info(category):
    title, dasp, swc, fix = CATEGORIES.get(category, CATEGORIES["other"])
    return {"title": title, "dasp": dasp, "swc": list(swc), "fix": fix}


def norm_severity(value):
    v = (value or "").strip().lower()
    if v in ("high", "medium", "low"):
        return v
    return "info"  # Informational, Optimization, unknown


def norm_confidence(value):
    v = (value or "").strip().lower()
    return v if v in CONF_RANK else "medium"
