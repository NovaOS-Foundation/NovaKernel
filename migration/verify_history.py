#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Independently compare selected trees, ancestry and attribution against the original."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
MOVE = "3294ebf48849de02b97e57b6990205ed66b891dd"
ENV = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
ENV.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="",
           GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_OPTIONAL_LOCKS="0")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def git(repo, *args):
    return sp.check_output(["git", "-C", repo, *args], env=ENV)


def tree(repo, rev, names=(), prefix=b""):
    result = {}
    for entry in git(repo, "ls-tree", "-rz", rev, "--", *names).split(b"\0"):
        if entry:
            spec, path = entry.split(b"\t", 1)
            require(prefix + path not in result, "duplicate path")
            result[prefix + path] = spec
    return result


def metadata(repo, rev):
    headers, message = git(repo, "cat-file", "commit", rev).split(b"\n\n", 1)
    return [h for h in headers.splitlines() if h.split(b" ", 1)[0] in
            (b"author", b"committer", b"encoding")], message


def verify(source):
    lock = json.loads((HERE / "source.lock.json").read_bytes())
    raw = (HERE / "history.json").read_bytes()
    require(hashlib.sha256(raw).hexdigest() == lock["mapping_sha256"], "mapping digest")
    report = json.loads(raw)
    base, tip = lock["revision"], lock["projection"]
    require(report["source"] == base and report["tip"] == tip, "mapping endpoints")
    mapping = report["revisions"]
    scope = json.loads((HERE / "scope.json").read_bytes())
    old_scope = [n.removeprefix("novaOS/") for n in scope]
    moved = set(git(source, "rev-list", "--ancestry-path", MOVE + ".." + base).decode().split())
    moved.add(MOVE)
    actual = {}
    for line in git(ROOT, "rev-list", "--parents", tip).decode().splitlines():
        rev, *parents = line.split()
        actual[rev] = parents
    seen, ancestors = set(), {}
    for line in git(source, "rev-list", "--reverse", "--topo-order", "--parents", base).decode().splitlines():
        old, *parents = line.split()
        row = mapping[old]
        new = row["target"]
        require(new in actual, old)
        expected = tree(source, old, scope) if old in moved else tree(source, old, old_scope, b"novaOS/")
        require(tree(ROOT, new) == expected, old + " paths, modes or blobs")
        require(git(ROOT, "rev-parse", new + "^{tree}").decode().strip() == row["tree"], old + " tree")
        tips = list(dict.fromkeys(mapping[p]["target"] for p in parents))
        tips = [p for p in tips if not any(p in ancestors[q] for q in tips)]
        if row["action"] == "unchanged":
            require(tips == [new], old + " collapsed parent")
        else:
            require(row["action"] == "projected" and new not in ancestors, old + " action")
            require(actual[new] == tips, old + " parents")
            require(metadata(source, old) == metadata(ROOT, new), old + " metadata")
            ancestors[new] = set(tips).union(*(ancestors[p] for p in tips))
        seen.add(old)
    require(seen == set(mapping) and set(ancestors) == set(actual), "coverage")
    require(mapping[base]["target"] == tip, "tip")
    print(len(seen), len(ancestors), tip)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("source", type=Path)
    verify(cli.parse_args().source)
