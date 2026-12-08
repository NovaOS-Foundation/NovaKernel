#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Compare 5U alone on Darwin. This does not run or replace qualifier.sh."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FIVE = "novaOS/boot/diagnostic-5u"
SHARED = "novaOS/boot/diagnostic-5e/topologie5i.rs"
RUST = ["rustup", "run", "stable"]
TARGETS = ["x86_64-unknown-uefi", "x86_64-unknown-none", "aarch64-unknown-none-softfloat"]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(repo, rev, work, env):
    work.mkdir()
    files = json.loads((ROOT / "migration/inventory.json").read_text())
    for name, spec in files.items():
        if name != SHARED and not name.startswith(FIVE + "/"):
            continue
        dest = work / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(sp.check_output(["git", "-C", repo, "cat-file", "blob", rev + ":" + name], env=env))
        require(sha(dest) == spec["sha256"], name)
        dest.chmod(int(spec["mode"], 8) & 0o777)

    def run(*cmd, extra=None):
        return sp.check_output(cmd, cwd=work, env=dict(env, **(extra or {})), text=True)

    data = dict(tests={}, products={})
    for target, mode in (("aarch64-apple-darwin", "arm64"), ("x86_64-apple-darwin", "x86_64")):
        run(*RUST, "rustc", "--edition", "2024", "--test", "-D", "warnings", "--target", target,
            FIVE + "/lib.rs", "-o", target)
        run("lipo", "-verify_arch", mode, target)
        result = run("/usr/bin/arch", "-" + mode, work / target, "--test-threads=1")
        passed = sorted(line for line in result.splitlines() if line.startswith("test ") and line.endswith(" ... ok"))
        require(len(passed) == 45 and "45 passed; 0 failed; 0 ignored" in result, target)
        data["tests"][target] = passed
        data["products"][target] = sha(work / target)
    for target in TARGETS:
        run(*RUST, "cargo", "build", "--release", "--locked", "--offline", "--manifest-path",
            FIVE + "/Cargo.toml", "--target-dir", work / "cargo", "--target", target,
            extra=dict(RUSTC=run("rustup", "which", "--toolchain", "stable", "rustc").strip(),
                       RUSTFLAGS="-D warnings"))
        data["products"][target] = sha(work / "cargo" / target / "release/libnovaos_vtd_multi.rlib")
    return data


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--os", type=Path, required=True)
    cli.add_argument("--work", type=Path, required=True, help="existing private directory under OS-build")
    args = cli.parse_args()
    lock = json.loads((ROOT / "migration/source.lock.json").read_text())
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_ALLOW_PROTOCOL="", GIT_NO_REPLACE_OBJECTS="1", GIT_NO_LAZY_FETCH="1",
               CARGO_NET_OFFLINE="true", CARGO_INCREMENTAL="0")
    with tempfile.TemporaryDirectory(dir=args.work.resolve(strict=True)) as tmp:
        work = Path(tmp) / "source"
        before = build(args.os, lock["revision"], work, env)
        saved = Path(tmp) / "reference"
        work.rename(saved)
        after = build(ROOT, lock["projection"], work, env)
        require(before == after, "different tests or product digests")
        for target in after["products"]:
            name = Path("cargo") / target / "release/libnovaos_vtd_multi.rlib" if target in TARGETS else Path(target)
            require((saved / name).read_bytes() == (work / name).read_bytes(), target)
        print(json.dumps(after, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
