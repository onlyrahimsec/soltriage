"""Stand-in for `slither` in tests: replays recorded outputs from FAKE_FIXTURES."""
import os
import shutil
import sys
import time

args = sys.argv[1:]
if args and args[0] == "--version":
    print("0.11.6")
    sys.exit(0)
target = args[0]
out = args[args.index("--json") + 1]
solc = args[args.index("--solc") + 1]
if not (os.path.isfile(solc) and os.access(solc, os.X_OK)):
    sys.stderr.write(f"fake slither: solc not executable: {solc}\n")
    sys.exit(2)
if os.environ.get("FAKE_SLEEP"):
    time.sleep(float(os.environ["FAKE_SLEEP"]))
stem = os.path.basename(target)[:-4]
fx = os.environ["FAKE_FIXTURES"]
err = os.path.join(fx, f"slither_{stem}.stderr.txt")
if os.path.exists(err):
    sys.stderr.write(open(err).read())
    sys.exit(1)
src = os.path.join(fx, f"slither_{stem}.json")
if not os.path.exists(src):
    sys.stderr.write("Traceback (most recent call last):\nKeyError: no fixture\n")
    sys.exit(1)
shutil.copyfile(src, out)
sys.exit(255)
