"""Stand-in for the `docker` CLI in tests. `run` maps the bind mounts back to host paths and starts the fake engine
that the image would contain, so SolTriage's real Docker code path is exercised without a Docker daemon."""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
args = sys.argv[1:]
log = os.environ.get("FAKE_DOCKER_LOG")


def record(entry):
    if log:
        with open(log, "a") as f:
            f.write(json.dumps(entry) + "\n")


if os.environ.get("FAKE_DOCKER_DOWN"):
    sys.stderr.write("Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?\n")
    sys.exit(1)
cmd = args[0]
if cmd == "version":
    print("27.3.1")
    sys.exit(0)
if cmd == "image":
    image = args[-1]
    have = os.environ.get("FAKE_DOCKER_IMAGES", "")
    if image in have.split(","):
        print("sha256:abc")
        sys.exit(0)
    sys.exit(1)
if cmd == "pull":
    record({"pull": args[1]})
    sys.exit(0)
if cmd == "kill":
    record({"kill": args[1]})
    sys.exit(0)
if cmd != "run":
    sys.exit(f"fake docker: unsupported {cmd}")
record({"run": args})
i, mounts, env, workdir, name, network = 1, [], {}, None, None, None
while i < len(args):
    a = args[i]
    if a == "--rm":
        i += 1
    elif a in ("--name", "--network", "--platform", "-w", "-e", "--mount"):
        v = args[i + 1]
        if a == "--name":
            name = v
        elif a == "--network":
            network = v
        elif a == "-w":
            workdir = v
        elif a == "-e":
            k, _, val = v.partition("=")
            env[k] = val
        elif a == "--mount":
            parts = dict(p.split("=", 1) if "=" in p else (p, True) for p in v.split(","))
            mounts.append((parts["source"], parts["target"], "readonly" in parts))
        i += 2
    else:
        break
image, rest = args[i], args[i + 1:]
if network != "none":
    sys.exit("fake docker: containers must run with --network none")


def host(p):
    for src, tgt, _ in sorted(mounts, key=lambda m: -len(m[1])):
        if p == tgt or p.startswith(tgt + "/"):
            return src + p[len(tgt):]
    return p


rest = [host(a) for a in rest]
env = {k: host(v) for k, v in env.items()}
if "toolbox" in image:
    assert rest[0] == "slither", rest
    engine, eargs = "fake_slither.py", rest[1:]
elif "myth" in image:
    engine, eargs = "fake_myth.py", rest  # the Mythril image's entrypoint runs `myth`
else:
    sys.exit(f"fake docker: unknown image {image}")
full_env = dict(os.environ)
full_env.update(env)
r = subprocess.run([sys.executable, os.path.join(HERE, engine)] + eargs, cwd=host(workdir), env=full_env)
sys.exit(r.returncode)
