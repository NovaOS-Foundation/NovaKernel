# SPDX-License-Identifier: MIT
"""Dessin Spleen 9×18 de NovaOS. Voir licenses/Spleen.txt (BSD-2-Clause).

Les fûts du dessin 10×20 gardent leur épaisseur. Retirer une colonne
vide et raccourcir les parties répétées entre accents et jambages.
La ligne de base avance de deux rangs. Aucun filtrage dans le noyau.
"""
from itertools import combinations
from compacte import ALPHABET, RACINE

def tracer(c, source):
    lignes = [int.from_bytes(source[i:i+2], "big") >> 6 for i in range(0,40,2)]
    if any(x & 512 for x in lignes):
        assert not any(x & 1 for x in lignes)
        lignes = [x >> 1 for x in lignes]
    def cout(coupes):
        reste = [i for i in range(20) if i not in coupes]
        # Préserver les rangs uniques, les blancs séparateurs et les
        # jonctions. À égalité, répartir les retraits dans le corps.
        perte = sum(min((lignes[i]^lignes[j]).bit_count() for j in reste
                        if abs(i-j)<=2) for i in coupes)
        ruptures = sum((lignes[i]^lignes[j]).bit_count()**2 for i,j in zip(reste,reste[1:]))
        a,b = coupes
        return (perte,ruptures,(a-7)**2+(b-12)**2)
    coupes = min(combinations(range(5,15),2),key=cout)
    dessin = [v for i,v in enumerate(lignes) if i not in coupes]
    # Corrections de chasse fixe. Garder les deux points carrés, les
    # diagonales jointives, les trois fûts séparés et le rond de Å ouvert.
    if c in ":;":
        dessin=[0]*6+[0x30]*2+[0]*4+[0x30]*2+([0x60] if c==";" else [0])+[0]*3
    elif c in "mwx":
        corps={"m":[0xf6,0xdb,0xdb,0xdb,0xdb,0xdb,0xdb,0xdb],
               "w":[0xc3,0xc3,0xc3,0xdb,0xdb,0xdb,0x7e,0x66],
               "x":[0xc3,0x66,0x3c,0x18,0x18,0x3c,0x66,0xc3]}
        dessin[6:14]=[x<<1 for x in corps[c]]
    elif c=="Å":
        dessin[:9]=[0x30,0x48,0x30,0,0x78,0xcc,0x186,0x186,0x1fe]
    assert len(dessin)==18 and all(0<=x<512 for x in dessin),c
    return b"".join((x<<7).to_bytes(2,"big") for x in dessin)

def construire():
    source=(RACINE/"spleen-10x20.bin").read_bytes()
    assert len(source)==40*len(ALPHABET)
    return b"".join(tracer(chr(c),source[i*40:i*40+40]) for i,c in enumerate(ALPHABET))

if __name__=="__main__":
    (RACINE/"spleen-9x18.bin").write_bytes(construire())
