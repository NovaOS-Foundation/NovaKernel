#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Adapted from NovaSDK df8e59aa migration/project.py, MIT, NaviStorm.
"""Project only the public ancestry listed in scope.json, offline, into a new repo."""
import argparse
import json
import os
from pathlib import Path
import subprocess as sp

BASE = "f1b0373a5811287064add8238c3b1483e42e60bd"
MOVE = "3294ebf48849de02b97e57b6990205ed66b891dd"
SCOPE = json.loads(Path(__file__).with_name("scope.json").read_text())


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def git(repo, *args, data=None):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_ALLOW_PROTOCOL="file", GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1",
               GIT_OPTIONAL_LOCKS="0", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    return sp.check_output(["git", "-c", "core.hooksPath=" + os.devnull, "-c", "gc.auto=0",
                            "-C", repo, *args], input=data, env=env)


def metadata(raw):
    headers, message = raw.split(b"\n\n", 1)
    keep = [h for h in headers.splitlines() if h.startswith((b"author ", b"committer ", b"encoding "))]
    for key in (b"author ", b"committer "):
        require(sum(h.startswith(key) for h in keep) == 1, "invalid attribution")
    return b"\n".join(keep) + b"\n\n" + message


def export(src, dst, report):
    require(not dst.exists() and not report.exists(), "fresh destinations required")
    require(not dst.is_relative_to(src) and not report.is_relative_to(src), "keep source separate")
    require(git(src, "rev-parse", "--is-shallow-repository").strip() == b"false", "full history required")
    graph = git(src, "rev-list", "--parents", "--reverse", "--topo-order", BASE).decode().splitlines()
    require(MOVE in {r.split()[0] for r in graph}, "missing reorganisation")
    dst.mkdir(mode=0o700)
    git(dst, "init", "-q", "--template=", "-b", "main")
    cache, blobs = {}, set()

    def tree(folder):
        entries = []
        for name, value in folder.items():
            entry = b"040000 tree " + tree(value).encode() if isinstance(value, dict) else value
            entries.append(entry + b"\t" + name + b"\0")
        body = b"".join(sorted(entries))
        if body not in cache:
            cache[body] = git(dst, "mktree", "--missing", "-z", data=body).decode().strip()
        return cache[body]

    early = [p.removeprefix("novaOS/") for p in SCOPE if p.startswith("novaOS/")]
    moved, history, ancestors, trees = set(), {}, {}, {}
    for line in graph:
        source, *parents = line.split()
        if source == MOVE or moved.intersection(parents):
            moved.add(source)
        current = source in moved
        files = {}
        entries = git(src, "ls-tree", "-rz", source, "--", *(SCOPE if current else early))
        for row in entries.split(b"\0"):
            if not row:
                continue
            spec, path = row.split(b"\t", 1)
            require(spec.startswith((b"100644 blob ", b"100755 blob ")), "unexpected entry")
            blobs.add(spec.split()[2])
            parts = (path if current else b"novaOS/" + path).split(b"/")
            folder = files
            for part in parts[:-1]:
                folder = folder.setdefault(part, {})
            folder[parts[-1]] = spec
        root = tree(files) if files else None
        tips = list(dict.fromkeys(history[p]["target"] for p in parents if history[p]["target"]))
        tips = [h for h in tips if not any(h in ancestors[q] for q in tips)]
        if root is None:
            require(not tips, "unexpected complete removal")
            head, action = None, "outside"
        elif len(tips) == 1 and trees[tips[0]] == root:
            head, action = tips[0], "unchanged"
        else:
            body = ("tree " + root + "\n" + "".join("parent " + p + "\n" for p in tips)).encode()
            body += metadata(git(src, "cat-file", "commit", source))
            head = git(dst, "hash-object", "-w", "-t", "commit", "--stdin", data=body).decode().strip()
            require(git(dst, "cat-file", "commit", head) == body, "commit mismatch")
            ancestors[head] = set(tips).union(*(ancestors[p] for p in tips))
            trees[head], action = root, "projected"
        history[source] = dict(target=head, tree=root, action=action)

    # Pack only the named blobs. No history outside the projection is imported.
    pack = git(src, "pack-objects", "--stdout", "--window=0", "--no-reuse-delta",
               data=b"\n".join(sorted(blobs)) + b"\n")
    git(dst, "index-pack", "--stdin", data=pack)
    tip = history[BASE]["target"]
    require(set(git(dst, "rev-list", tip).decode().split()) == set(trees), "lost history")
    require(git(dst, "ls-tree", "-rz", tip) == git(src, "ls-tree", "-rz", BASE, "--", *SCOPE),
            "source mismatch")
    git(dst, "update-ref", "refs/heads/main", tip, "0"*40)
    git(dst, "read-tree", tip)
    git(dst, "checkout-index", "--all")
    git(dst, "fsck", "--full", "--strict")
    with report.open("x") as f:
        json.dump(dict(source=BASE, tip=tip, revisions=history), f, sort_keys=True, indent=2)
        f.write("\n")
    print(tip, len(trees), len(history))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "destination", "report"):
        cli.add_argument(name, type=Path)
    args = cli.parse_args()
    export(*(p.resolve() for p in (args.source, args.destination, args.report)))
