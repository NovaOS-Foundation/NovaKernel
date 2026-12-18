#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Contrôle de construction KASLR et W^X du noyau ELF NovaOS.

Exige un exécutable indépendant de la position (ET_DYN avec PT_DYNAMIC), des
relocations exclusivement relatives, aucune relocation dans un segment
exécutable et aucun segment à la fois inscriptible et exécutable.
"""
import struct
import sys

PF_X, PF_W = 1, 2
PT_LOAD, PT_DYNAMIC = 1, 2
DT_NULL, DT_RELA, DT_RELASZ, DT_RELAENT, DT_TEXTREL, DT_REL, DT_RELR = 0, 7, 8, 9, 22, 17, 36
RELATIVE = {62: 8, 183: 1027}  # EM_X86_64 → R_X86_64_RELATIVE, EM_AARCH64 → R_AARCH64_RELATIVE
LINK_BASE = 0xFFFFFFFF80000000


def fail(reason):
    raise SystemExit(f"KASLR/W^X : {reason}")


def check(path):
    data = open(path, "rb").read()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        fail("ELF64 petit-boutiste attendu")
    etype, machine = struct.unpack_from("<HH", data, 16)
    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    if etype != 3:
        fail("le noyau n’est pas relogeable (ET_DYN attendu)")
    if machine not in RELATIVE:
        fail(f"architecture inconnue {machine}")
    loads, dynamic = [], None
    for i in range(phnum):
        ptype, flags, off, vaddr, _, filesz, memsz, _ = struct.unpack_from("<IIQQQQQQ", data, phoff + i * phentsize)
        if ptype == PT_LOAD:
            if flags & PF_W and flags & PF_X:
                fail(f"segment W+X à {vaddr:#x}")
            loads.append((vaddr, vaddr + memsz, flags, off, filesz))
        elif ptype == PT_DYNAMIC:
            dynamic = (off, filesz)
    if dynamic is None:
        fail("PT_DYNAMIC absent")
    if min(v for v, *_ in loads) != LINK_BASE:
        fail("base de liaison inattendue")
    tags = {}
    for j in range(0, dynamic[1], 16):
        tag, value = struct.unpack_from("<qQ", data, dynamic[0] + j)
        if tag == DT_NULL:
            break
        tags[tag] = value
    if DT_REL in tags or DT_RELR in tags:
        fail("format de relocation non pris en charge par le contrôle")

    def offset(vaddr):
        for start, end, _, off, filesz in loads:
            if start <= vaddr < start + filesz:
                return off + vaddr - start
        fail(f"adresse {vaddr:#x} hors fichier")

    count = 0
    if DT_RELA in tags:
        if tags.get(DT_RELAENT) != 24:
            fail("taille d’entrée RELA")
        base = offset(tags[DT_RELA])
        for k in range(0, tags[DT_RELASZ], 24):
            r_offset, info, _ = struct.unpack_from("<QQq", data, base + k)
            if info & 0xFFFFFFFF != RELATIVE[machine] or info >> 32:
                fail(f"relocation non relative à {r_offset:#x}")
            seg = next((s for s in loads if s[0] <= r_offset < s[1]), None)
            if seg is None or seg[2] & PF_X:
                fail(f"relocation dans le texte ou hors image à {r_offset:#x}")
            count += 1
    return dict(machine=machine, relocations=count, segments=len(loads), textrel=DT_TEXTREL in tags)


if __name__ == "__main__":
    for elf in sys.argv[1:]:
        print(elf, check(elf))
