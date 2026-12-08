#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Compare two cold builds made successively at one absolute path."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import tomllib

TARGETS = {"aarch64-unknown-none-softfloat": 183, "x86_64-unknown-none": 62}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def dependencies(release, original):
    words = (release / "novaos.d").read_text().split()
    require(words[0] == str(original / release.relative_to(release.parents[3]) / "novaos") + ":",
            "different build path")
    inputs = set()
    for word in words[1:]:
        if word.endswith(":"):
            continue
        path = Path(os.path.normpath(word))
        require(path.is_relative_to(original), f"unexpected dependency {word}")
        inputs.add(path.relative_to(original).as_posix())
    return sorted(inputs)


def products(release, expected):
    catalog, = (release / "build").glob("novaos-*/out/cli_catalog.rs")
    group = {name: (release if name == "novaos" else catalog.parent) / name for name in expected}
    group["libnova_system.rlib"] = release / "libnova_system.rlib"
    for path in (release / "deps").glob("*.rlib"):
        group["deps/" + path.name] = path
    return group


def compare(before, after, original):
    report = Path("components/raccordement/novasdk/retrait/comparison.json")
    require((before / report).read_bytes() == (after / report).read_bytes(), "reference report")
    baseline = json.loads((before / report).read_bytes())
    targets = {}
    require(set(baseline["products"]) == TARGETS.keys(), "targets")
    for isa, machine in TARGETS.items():
        expected = baseline["products"][isa]
        require(len(expected) == 42 and "novaos" in expected, "03C inventory")
        a, b = [root / "novaOS/target" / isa / "release" for root in (before, after)]
        inputs = dependencies(a, original)
        require(inputs == dependencies(b, original), "dependency mismatch")
        left, right = products(a, expected), products(b, expected)
        require(left.keys() == right.keys(), "output list")
        hashes = {}
        for name, path in sorted(left.items()):
            require(path.read_bytes() == right[name].read_bytes(), f"different {isa} {name}")
            hashes[name] = digest(path)
        # Cross-path differences are reported separately from pair equality.
        historical = dict(expected, **{"libnova_system.rlib": baseline["workspace_libraries"][isa]})
        differences = sorted(n for n, value in historical.items() if hashes[n] != value)
        header = left["novaos"].read_bytes()[:20]
        require(header[:6] == b"\x7fELF\x02\x01" and int.from_bytes(header[18:20], "little") == machine,
                "wrong ELF machine")
        targets[isa] = dict(machine=machine, sha256=hashes, inputs=inputs, differences_vs_03C=differences)
    metadata = {}
    for name in ("novaOS/Cargo.toml", "novaOS/Cargo.lock", "novaOS/.cargo/config.toml",
                 "novaOS/rust-toolchain.toml", "novaOS/kernel/Cargo.toml", "novaOS/kernel/build.rs",
                 "novaOS/kernel/linker.ld", "novaOS/Makefile", "components/Cargo.toml",
                 "components/Cargo.lock", "components/novacoreutils.lock.json",
                 "components/novafs.lock.json", "components/novasdk.lock.json"):
        require((before / name).read_bytes() == (after / name).read_bytes(), name)
        metadata[name] = digest(after / name)
    features = tomllib.loads((after / "novaOS/kernel/Cargo.toml").read_text())["features"]
    return dict(targets=targets, inputs=metadata, features=features, reference=digest(before / report))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("before", "after", "original"):
        cli.add_argument(name, type=Path)
    args = cli.parse_args()
    print(json.dumps(compare(args.before, args.after, args.original.resolve()), indent=2, sort_keys=True))
