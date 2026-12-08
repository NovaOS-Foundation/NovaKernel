#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline fault injection in disposable directories. Never mutate the supplied repositories."""
import argparse
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
META = ROOT / "migration"
NAME = "novaOS/kernel/src/main.rs"
ENV = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
ENV.update(GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1", GIT_ALLOW_PROTOCOL="",
           GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_OPTIONAL_LOCKS="0")


def git(repo, *args, data=None):
    return sp.check_output(["git", "-C", repo, *args], env=ENV, input=data, stderr=sp.PIPE)


def test(args, tmp):
    lock = json.loads((META / "source.lock.json").read_bytes())
    oid = json.loads((META / "inventory.json").read_bytes())[NAME]["blob"]
    seen = []
    out = tmp / "system"
    mark = tmp / "invoked"
    fake = tmp / "make"
    fake.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$WITNESS"\n')
    fake.chmod(0o700)
    env = dict(ENV, PATH=str(tmp) + os.pathsep + ENV["PATH"], WITNESS=str(mark))

    def case(name, reason=None, action="build", repo=ROOT, dest=out):
        mark.unlink(missing_ok=True)
        cmd = [sys.executable, "-IB", ROOT / "tools/assemble.py", action, dest, "--os", args.os,
               "--kernel", repo, "--arch", "x86_64", "--fs", args.fs, "--sdk", args.sdk, "--utils", args.utils]
        result = sp.run(cmd, env=env, stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
        if reason is None:
            ok = result.returncode == 0 and mark.exists() == (action == "build")
            if ok and mark.exists():
                ok = mark.read_text().splitlines() == ["-j8", "-C", str(dest / "novaOS"), "ARCH=x86_64", "kernel"]
        else:
            ok = result.returncode != 0 and reason in result.stdout and not mark.exists()
        if not ok:
            raise RuntimeError(name + "\n" + result.stdout[-1600:])
        seen.append(dict(case=name, expected=reason or "accept", invoked_make=mark.exists()))

    # Fresh object database, no alternate or shared writable pack. Copy the exact tree
    # and commit but deliberately omit one blob even though NovaOS still contains it.
    partial = tmp / "partial"
    git(tmp, "init", "--quiet", "--template=", "-b", "main", partial)
    case("empty repository", "not a tree", "assemble", partial, tmp / "absent")
    rev = lock["projection"]
    names = {rev, lock["tree"]}
    for row in git(ROOT, "ls-tree", "-rt", rev).decode().splitlines():
        names.add(row.split()[2])
    names.remove(oid)
    pack = git(ROOT, "pack-objects", "--stdout", "--window=0", "--no-reuse-delta",
               data=("\n".join(sorted(names)) + "\n").encode())
    git(partial, "index-pack", "--stdin", data=pack)
    case("missing blob despite historical copy", oid, "assemble", partial, tmp / "missing")
    path = partial / ".git/objects" / oid[:2] / oid[2:]
    path.parent.mkdir(exist_ok=True)
    with path.open("xb") as stream:
        stream.write(zlib.compress(b"blob 3\0bad"))
    case("false loose blob", "kernel object", "assemble", partial, tmp / "corrupt")
    path.unlink()
    real = git(ROOT, "cat-file", "blob", oid)
    if git(partial, "hash-object", "-w", "--stdin", data=real).decode().strip() != oid:
        raise ValueError("fixture blob")
    dirty = partial / NAME
    dirty.parent.mkdir(parents=True)
    dirty.write_bytes(b"not the Git object")
    case("dirty checkout ignored", action="assemble", repo=partial)
    if (out / NAME).read_bytes() != real:
        raise ValueError("checkout leak")
    case("occupied output", "occupied destination", "assemble")
    case("valid gate")
    case("missing repository", "No such file", repo=tmp / "missing-repo")
    case("wrong repository", "not a tree", repo=args.sdk)
    p = out / NAME
    p.write_bytes(real + b"\n")
    case("edited input", "kernel input")
    p.write_bytes(real)
    p.chmod(0o755)
    case("changed mode", "kernel input")
    p.chmod(0o644)
    copy = tmp / "copy"
    p.rename(copy)
    case("missing assembled file", NAME)
    p.symlink_to(copy)
    case("symlink", "linked path")
    p.unlink()
    p.hardlink_to(copy)
    case("hardlink", "unsafe type")
    p.unlink()
    copy.rename(p)
    extra = p.with_name("unexpected.rs")
    extra.touch()
    case("extra source", "unexpected kernel path")
    extra.unlink()
    shared = out / "novaOS/boot/diagnostic-5e/topologie5i.rs"
    old = shared.read_bytes()
    shared.write_bytes(b"")
    case("shared 5I modified", "kernel input")
    shared.write_bytes(old)
    receipt = out / "components/.novakernel.json"
    old = receipt.read_bytes()
    receipt.write_text("{}")
    case("wrong receipt", "invalid receipt")
    receipt.unlink()
    case("missing receipt", ".novakernel.json")
    receipt.write_bytes(old)
    shadow = out / "novaOS/boot/diagnostic-5e/unexpected.rs"
    shadow.touch()
    case("extra system input", "system source inventory")
    shadow.unlink()
    case("restored gate")
    print(json.dumps(seen, indent=2))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("work", "os", "sdk", "fs", "utils"):
        cli.add_argument("--" + name, type=lambda s: Path(s).resolve(strict=True), required=True)
    args = cli.parse_args()
    with tempfile.TemporaryDirectory(dir=args.work) as directory:
        test(args, Path(directory))
