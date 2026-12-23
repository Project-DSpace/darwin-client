#!/usr/bin/env python3
"""The darwin-node revision this repository's tests run, checked in one place.

ant-core's tests and its `devnet` feature build darwin-node, the Darwin
network's node, at a pinned git revision, and the browser harness runs that
revision's ant-devnet. The revision is written in four places, which this
script checks agree:

- ant-core/browser-tests/node-revision: the repository, then the revision;
- ant-core/Cargo.toml: the `ant-node` dependency and dev-dependency;
- Cargo.toml: the `webrtc` patch, darwin-node's patched copy;
- Cargo.lock: every package resolved from darwin-node.

With --vendored it also fetches that revision, into a temporary repository,
and checks that this repository's vendor/ant-protocol and vendor/saorsa-core,
as committed at HEAD, are darwin-node's at the revision: the same git trees,
so every file is byte for byte the same, as committed. The workspace's
`[patch]` builds darwin-node against this repository's copies, so a copy that
drifted from darwin-node's would never show in a build, and a change to
either copy alone, here or in darwin-node, fails this check. In the same way
it checks that ant-core/resources/bootstrap_peers.toml, the starting peers, is
darwin-node's resources/bootstrap_peers.toml at the revision, byte for byte.

With --release, which release.yml runs before a client is published, it also
checks that the revision is on darwin-node's main (a released node, never an
unmerged branch commit) and has NODE_RELEASE_1A, node release 1a's commit on
that main, as an ancestor or is that commit.

    darwin-node-pin.py             check that the pins agree
    darwin-node-pin.py --vendored  and that both vendored copies and the starting
                                   peers are darwin-node's
    darwin-node-pin.py --release   and that the revision may be released against

Needs Python 3.11+ (tomllib), and git for --vendored.
"""

import pathlib
import re
import subprocess
import sys
import tempfile
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
NODE_REVISION = ROOT / "ant-core" / "browser-tests" / "node-revision"
# The copies of darwin-node's vendored crates: its price curve's protocol
# crate, and the network library that dials a verified direct address before
# a relay.
VENDORED = ("vendor/ant-protocol", "vendor/saorsa-core")
# The starting peers of the network, which both repositories ship: the file
# here, and darwin-node's.
STARTING_PEERS = "ant-core/resources/bootstrap_peers.toml"
NODE_STARTING_PEERS = "resources/bootstrap_peers.toml"

# The oldest darwin-node revision a client release may be tested against:
# node release 1a's commit on darwin-node's main. Client release 1a's busy
# handling (a dial refused within REFUSAL_DETECTION_WINDOW, reads waiting on
# refused peers at most MAX_REFUSAL_WAITS times) needs nodes that refuse a
# browser session while busy, which node release 1a brings: it has to have
# run against those nodes before it is released. Every revision on main
# before that commit fails, whichever it is, not only main's head of today.
# It is set: node release 1a landed on darwin-node's main as this commit,
# released as v0.23.0+ds.16.
NODE_RELEASE_1A = "1315dccffef2ee924325712d59f831a761ed4b70"


class Mismatch(Exception):
    pass


def pinned():
    """(repository, revision) from node-revision."""
    words = NODE_REVISION.read_text(encoding="utf-8").split()
    if len(words) != 2 or not re.fullmatch(r"[0-9a-f]{40}", words[1]):
        raise Mismatch(
            f"{NODE_REVISION.relative_to(ROOT)} must hold darwin-node's repository URL, "
            "then a 40-character revision"
        )
    return words[0], words[1]


def load(path):
    with open(ROOT / path, "rb") as file:
        return tomllib.load(file)


def check_pins(repository, revision):
    """Every pin names `repository` at `revision`; returns what was checked."""
    problems = []
    manifests = [
        ("ant-core/Cargo.toml", "dependencies", "ant-node"),
        ("ant-core/Cargo.toml", "dev-dependencies", "ant-node"),
        ("Cargo.toml", "patch.crates-io", "webrtc"),
    ]
    for path, table, name in manifests:
        entry = load(path)
        for key in table.split("."):
            entry = entry.get(key, {})
        entry = entry.get(name)
        if not isinstance(entry, dict):
            problems.append(f"{path} has no [{table}] {name}")
            continue
        found = (entry.get("git"), entry.get("rev"))
        if found != (repository, revision):
            problems.append(f"{path} [{table}] {name} is {found}, not {(repository, revision)}")

    source = f"git+{repository}?rev={revision}#{revision}"
    from_node = []
    for package in load("Cargo.lock").get("package", []):
        package_source = package.get("source", "")
        if package_source.startswith(f"git+{repository}"):
            from_node.append(package["name"])
            if package_source != source:
                problems.append(
                    f"Cargo.lock resolves {package['name']} from {package_source}, not {source}"
                )
    for name in ("ant-node", "webrtc"):
        if name not in from_node:
            problems.append(f"Cargo.lock resolves no {name} from {repository}")
    if problems:
        raise Mismatch("\n".join(problems))
    return sorted(from_node)


def git(*args, cwd=ROOT):
    return subprocess.run(
        ["git", *args], cwd=cwd, capture_output=True, text=True, check=True
    ).stdout.strip()


def tree_entries(tree, cwd):
    """path -> (mode, object) for every file under `tree`."""
    entries = {}
    for line in git("ls-tree", "-r", "--full-tree", tree, cwd=cwd).splitlines():
        meta, path = line.split("\t", 1)
        mode, _, obj = meta.split(" ")
        entries[path] = (mode, obj)
    return entries


def object_id(name, cwd):
    """The object `name` (such as HEAD:vendor/x) names, or None if none."""
    found = subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", name],
        cwd=cwd, capture_output=True, text=True,
    )
    return found.stdout.strip() if found.returncode == 0 else None


def check_vendored(repository, revision, root=ROOT):
    """Each of VENDORED in the repository at `root`, as committed at HEAD, is
    darwin-node's at `revision`: the same git tree. So is STARTING_PEERS, the
    same git blob as NODE_STARTING_PEERS. Returns {copy: tree}."""
    ours = {copy: object_id(f"HEAD:{copy}", root) for copy in VENDORED}
    our_peers = object_id(f"HEAD:{STARTING_PEERS}", root)
    lines = []
    with tempfile.TemporaryDirectory() as scratch:
        git("init", "--quiet", "--bare", scratch, cwd=scratch)
        git("fetch", "--quiet", "--depth", "1", "--no-tags", repository, revision, cwd=scratch)
        for copy in VENDORED:
            theirs = object_id(f"{revision}:{copy}", scratch)
            if ours[copy] is None or theirs is None:
                side = "HEAD here" if ours[copy] is None else f"darwin-node at {revision}"
                lines.append(f"{copy} is missing from {side}")
                continue
            if ours[copy] == theirs:
                continue
            their_files = tree_entries(theirs, scratch)
            our_files = tree_entries(ours[copy], root)
            lines.append(
                f"{copy} at HEAD is tree {ours[copy]}; darwin-node's at {revision} is {theirs}:"
            )
            for path in sorted(our_files.keys() | their_files.keys()):
                if path not in their_files:
                    lines.append(f"  only here: {path}")
                elif path not in our_files:
                    lines.append(f"  only in darwin-node: {path}")
                elif our_files[path] != their_files[path]:
                    lines.append(f"  differs: {path}")
        their_peers = object_id(f"{revision}:{NODE_STARTING_PEERS}", scratch)
        if our_peers is None:
            lines.append(f"{STARTING_PEERS} is missing from HEAD here")
        if their_peers is None:
            lines.append(f"{NODE_STARTING_PEERS} is missing from darwin-node at {revision}")
        if None not in (our_peers, their_peers) and our_peers != their_peers:
            lines.append(
                f"{STARTING_PEERS} at HEAD is not darwin-node's {NODE_STARTING_PEERS} at "
                f"{revision}: copy darwin-node's file over {STARTING_PEERS} and commit it. If the "
                "file here is the newer one, copy it to darwin-node and move the pin to that commit"
            )
    if lines:
        raise Mismatch("\n".join(lines))
    return ours


def check_release(repository, revision, oldest=NODE_RELEASE_1A):
    """`revision` is on darwin-node's main and is `oldest` or descends from it."""
    with tempfile.TemporaryDirectory() as scratch:
        git("init", "--quiet", "--bare", scratch, cwd=scratch)
        git(
            "fetch", "--quiet", "--filter=blob:none", "--no-tags", repository,
            "+refs/heads/main:refs/heads/main", cwd=scratch,
        )
        on_main = subprocess.run(
            ["git", "merge-base", "--is-ancestor", revision, "refs/heads/main"],
            cwd=scratch, capture_output=True, text=True,
        )
        if on_main.returncode != 0:
            raise Mismatch(
                f"{revision} is not on darwin-node's main: a client release is "
                "tested against a released node, never an unmerged branch commit"
            )
        if oldest is None:
            raise Mismatch(
                f"{revision} can't be released against: node release 1a has no commit "
                "on darwin-node's main yet, so every revision there is from before it, "
                "and client release 1a's busy handling has never run against a node "
                "that refuses a session while busy. Move the pin to node release 1a's "
                "commit on darwin-node's main and set NODE_RELEASE_1A to it first"
            )
        from_it = subprocess.run(
            ["git", "merge-base", "--is-ancestor", oldest, revision],
            cwd=scratch, capture_output=True, text=True,
        )
        if from_it.returncode != 0:
            raise Mismatch(
                f"{revision} can't be released against: it is from before node release "
                f"1a ({oldest}), which client release 1a's busy handling needs"
            )


def main(argv):
    if argv[1:] not in ([], ["--vendored"], ["--release"]):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        repository, revision = pinned()
        packages = check_pins(repository, revision)
        print(f"darwin-node {revision} ({repository}): {', '.join(packages)}")
        if argv[1:] in (["--vendored"], ["--release"]):
            for copy, tree in check_vendored(repository, revision).items():
                print(f"{copy} is darwin-node's at {revision} (tree {tree})")
            print(f"{STARTING_PEERS} is darwin-node's {NODE_STARTING_PEERS} at {revision}")
        if argv[1:] == ["--release"]:
            check_release(repository, revision)
            print(f"darwin-node {revision} is on its main, and may be released against")
    except Mismatch as mismatch:
        print(f"darwin-node-pin: {mismatch}", file=sys.stderr)
        return 1
    except subprocess.CalledProcessError as error:
        print(f"darwin-node-pin: {' '.join(error.cmd)} failed: {error.stderr}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
