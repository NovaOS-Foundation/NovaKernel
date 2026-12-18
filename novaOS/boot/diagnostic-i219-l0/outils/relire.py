#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Reconstitue les rapports NVL0 à partir des lignes QR (une par ligne sur
l'entrée standard, telles que lire_qr les émet) et les décode en JSON.

Trame : "NVL0" genre(1) indice(2) total(2) sha8(16 hex) puis Base45.
Charge : "NVL0" version genre, puis TLV (type u8, longueur u16, données).
"""
import hashlib
import json
import struct
import sys

B45 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:"
PHASES = {ord("E"): "E", ord("S"): "S", ord("X"): "X"}
CHAMPS_VTD = [("base", "Q"), ("ver", "I"), ("cap", "Q"), ("ecap", "Q"), ("gsts", "I"), ("rtaddr", "Q"),
              ("fsts", "I"), ("fectl", "I"), ("pmen", "I"), ("plmbase", "I"), ("plmlimit", "I"),
              ("phmbase", "Q"), ("phmlimit", "Q"), ("iqh", "Q"), ("iqt", "Q"), ("iqa", "Q"), ("irta", "Q")]


def base45(s):
    v = [B45.index(c) for c in s]
    out = bytearray()
    for i in range(0, len(v) - 2, 3):
        n = v[i] + 45 * v[i + 1] + 2025 * v[i + 2]
        if n > 0xFFFF:
            raise ValueError("Base45 invalide")
        out += n.to_bytes(2, "big")
    r = len(v) % 3
    if r == 2:
        n = v[-2] + 45 * v[-1]
        if n > 0xFF:
            raise ValueError("Base45 invalide")
        out.append(n)
    elif r == 1:
        raise ValueError("Base45 tronqué")
    return bytes(out)


def blanchir(d, genre, i):
    """Annule le XOR xorshift32 appliqué par l'image (graine genre/indice)."""
    x = 0x4E564C30 ^ ((genre << 8) | i)
    out = bytearray()
    for b in d:
        x ^= (x << 13) & 0xFFFFFFFF
        x ^= x >> 17
        x ^= (x << 5) & 0xFFFFFFFF
        out.append(b ^ (x & 0xFF))
    return bytes(out)


def assembler(lignes):
    groupes = {}
    for l in lignes:
        l = l.strip()
        if not l.startswith("NVL0") or len(l) < 25:
            continue
        genre, i, n, sha = int(l[4]), int(l[5:7]), int(l[7:9]), l[9:25]
        g = groupes.setdefault((genre, sha), {"total": n, "trames": {}})
        if g["total"] != n:
            raise ValueError("Totaux contradictoires")
        donnees = blanchir(base45(l[25:]), genre, i)
        if g["trames"].setdefault(i, donnees) != donnees:
            raise ValueError(f"Trame {i} contradictoire")
    rapports = []
    for (genre, sha), g in sorted(groupes.items()):
        manque = [i for i in range(1, g["total"] + 1) if i not in g["trames"]]
        r = {"genre": genre, "sha8": sha, "total": g["total"], "manquantes": manque}
        if not manque:
            charge = b"".join(g["trames"][i] for i in range(1, g["total"] + 1))
            h = hashlib.sha256(charge).hexdigest()
            r["sha256"] = h
            r["integre"] = h[:16].upper() == sha
            if r["integre"]:
                r["contenu"] = decoder(charge)
        rapports.append(r)
    return rapports


def vtd(d):
    phase, idx, lu = d[0], d[1], d[2]
    o = 3
    r = {"phase": PHASES.get(phase, phase), "unite": idx, "lu": bool(lu)}
    for nom, f in CHAMPS_VTD:
        n = struct.calcsize("<" + f)
        r[nom] = f"{struct.unpack_from('<' + f, d, o)[0]:x}"
        o += n
    nf = d[o]
    o += 1
    r["frcd"] = [f"{struct.unpack_from('<Q', d, o + 16 * k + 8)[0]:016x}{struct.unpack_from('<Q', d, o + 16 * k)[0]:016x}"
                 for k in range(nf)]
    return r


def decoder(c):
    if c[:4] != b"NVL0" or c[4] != 1:
        raise ValueError("En-tête NVL0")
    out = {"genre": c[5], "tlv": []}
    o = 6
    while o < len(c):
        t, n = c[o], struct.unpack_from("<H", c, o + 1)[0]
        d = c[o + 3:o + 3 + n]
        if len(d) != n:
            raise ValueError("TLV tronqué")
        o += 3 + n
        if t == 1:
            e = {"version": d.decode()}
        elif t == 2:
            rev, uefi = struct.unpack_from("<II", d)
            e = {"firmware": d[8:].decode(errors="replace"), "revision": f"{rev:x}", "uefi": f"{uefi:x}"}
        elif t == 3:
            e = {"smbios": d[0], "chaines": d[1:].decode(errors="replace").split("|")}
        elif t == 4:
            e = dict(zip(["SecureBoot", "SetupMode", "AuditMode", "DeployedMode"], d))
        elif t == 5:
            v = struct.unpack("<12I", d)
            e = {"cpuid": [f"{x:08x}" for x in v]}
        elif t == 6:
            m = d[0]
            v = struct.unpack_from("<4Q", d, 1)
            e = {"msr": {n: (f"{v[i]:x}" if m >> i & 1 else None)
                         for i, n in enumerate(["FEATURE_CONTROL", "MTRRCAP", "SMRR_BASE", "SMRR_MASK"])}}
        elif t == 7:
            r, x = struct.unpack_from("<QQ", d)
            e = {"rsdp": f"{r:x}", "xsdt": f"{x:x}", "oem": d[16:22].decode(errors="replace")}
        elif t in (8, 9):
            a, l = struct.unpack_from("<QI", d)
            e = {"table": "DMAR" if t == 8 else "MCFG", "adresse": f"{a:x}", "longueur": l, "octets": d[12:].hex()}
        elif t == 10:
            e = {"vtd": vtd(d)}
        elif t == 11:
            e = {"config": f"{d[0]:02x}:{d[1]:02x}.{d[2]}", "octets": d[3:].hex()}
        elif t == 12:
            fs = []
            for k in range(1, len(d), 14):
                b, dv, f, h, s, u, i, cl = struct.unpack_from("<6BII", d, k)
                fs.append(f"{b:02x}:{dv:02x}.{f} {i & 0xffff:04x}:{i >> 16:04x} {cl:08x} h{h:02x} [{s:02x}-{u:02x}]")
            e = {"inventaire": fs, "tronque": bool(d[0])}
        elif t == 13:
            e = {"gop": struct.unpack("<4I", d)}
        elif t == 14:
            e = {"tsc_entree": struct.unpack_from("<Q", d)[0], "tsc_hz": struct.unpack_from("<Q", d, 8)[0]}
        elif t == 15:
            ebs = d[0]
            te, ts, tx, hz = struct.unpack_from("<4Q", d, 1)
            e = {"exit_boot_services": {1: "reussi", 2: "carte refusee", 3: "refuse"}.get(ebs, ebs),
                 "ms_entree_S": (ts - te) * 1000 // hz if hz else None, "ms_S_X": (tx - ts) * 1000 // hz if hz else None}
        elif t == 16:
            e = {"sha256_rapport_E": d.hex()}
        else:
            e = {"type": t, "octets": d.hex()}
        out["tlv"].append(e)
    return out


def main():
    print(json.dumps(assembler(sys.stdin.read().splitlines()), indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
