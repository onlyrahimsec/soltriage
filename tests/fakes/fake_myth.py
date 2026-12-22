"""Stand-in for `myth` in tests: replays recorded outputs from FAKE_FIXTURES."""
import os
import sys
import time

args = sys.argv[1:]
if args and args[0] == "version":
    print("Mythril version v0.24.8")
    sys.exit(0)
assert args[0] == "analyze", args
target = args[1]
ver = args[args.index("--solv") + 1]
assert "--no-onchain-data" in args and "-o" in args and args[args.index("-o") + 1] == "json", args
solcx = os.environ.get("SOLCX_BINARY_PATH", "")
if not os.path.isfile(os.path.join(solcx, f"solc-v{ver}")):
    print('{"error": "fake myth: solc-v%s missing in SOLCX_BINARY_PATH", "issues": [], "success": false}' % ver)
    sys.exit(0)
if os.environ.get("FAKE_SLEEP"):
    time.sleep(float(os.environ["FAKE_SLEEP"]))
stem = os.path.basename(target)[:-4]
fx = os.path.join(os.environ["FAKE_FIXTURES"], f"mythril_{stem}.json")
sys.stdout.write(open(fx).read() if os.path.exists(fx) else '{"error": null, "issues": [], "success": true}')
sys.exit(1)
