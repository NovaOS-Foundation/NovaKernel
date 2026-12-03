# SPDX-License-Identifier: MIT
"""Sous-ensemble latin de Spleen BSD-2-Clause. Sources et licence dans licenses/Spleen.txt."""
from pathlib import Path
import sys

for w,h in [(8,16),(12,24)]:
    nom=f"spleen-{w}x{h}"
    lignes=iter((Path(sys.argv[1])/(nom+".bdf")).read_text().splitlines())
    table={}
    for ligne in lignes:
        if ligne.startswith("ENCODING "):
            cp=int(ligne.split()[1])
        elif ligne.startswith("BBX "):
            boite=list(map(int,ligne.split()[1:]))
        elif ligne=="BITMAP":
            if boite[:3]!=[w,h,0]:
                raise ValueError(boite)
            table[cp]=bytes.fromhex("".join(next(lignes) for _ in range(h)))
    alphabet=[*range(32,127),*range(160,256),338,339,376,8364]
    data=b"".join(table[c] for c in alphabet)
    if len(data)!=len(alphabet)*h*((w+7)//8):
        raise ValueError(nom)
    Path(__file__).with_name(nom+".bin").write_bytes(data)
