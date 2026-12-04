# SPDX-License-Identifier: MIT
"""Matrice NovaOS dérivée de Spleen 12×24 (BSD-2-Clause, licenses/Spleen.txt).

La grille est ajustée hors du noyau. Les fûts, les diagonales, les accents
et les contreformes sont contrôlés sur la planche de référence. Un bit par
pixel, aucune interpolation de couverture. Conserver les sources 8 et 12.
"""
from itertools import combinations
from pathlib import Path

RACINE = Path(__file__).resolve().parent
ALPHABET = [*range(32,127), *range(160,256),338,339,376,8364]

def axe(traits, effacer, preferes):
    def cout(coupes):
        conserves = [i for i in range(len(traits)) if i not in coupes]
        # Privilégier les lignes ou colonnes répétées dans les fûts.
        perte = sum(min((traits[i]^traits[j]).bit_count() for j in conserves
                        if abs(i-j)<=2) for i in coupes)
        disparition = sum((traits[i] & ~((traits[i-1] if i else 0) |
                                         (traits[i+1] if i+1<len(traits) else 0))).bit_count()
                          for i in coupes)
        return 16*disparition + 3*perte + sum((a-b)**2 for a,b in zip(coupes,preferes))
    return min(effacer,key=cout)

# Alignement commun de la ligne de base, fûts de deux pixels et
# diagonales continues. Chaque octet décrit les huit colonnes centrales.
# Les chiffres répétés après * indiquent le nombre de lignes identiques.
LATIN = """
A 3 3c 66 c3*4 ff c3*6
B 3 fc c6 c3*3 c6 fc c6 c3*3 c6 fc
C 3 3f 60 c0*9 60 3f
D 3 fc c6 c3*9 c6 fc
E 3 3f 60 c0*4 fc c0*4 60 3f
F 3 3f 60 c0*4 fc c0*6
G 3 3f 60 c0*4 cf c3*4 63 3f
H 3 c3*6 ff c3*6
I 3 7e 18*11 7e
J 3 3f 03*10 06 fc
K 3 c3*2 c6*2 cc d8 f0 d8 cc c6*2 c3*2
L 3 c0*11 60 3f
M 3 c3 e7 ff db c3*9
N 3 c3 e3*2 f3*2 db*3 cf*2 c7*2 c3
O 3 3c 66 c3*9 66 3c
P 3 fc c6 c3*4 c6 fc c0*5
Q 3 3c 66 c3*7 db db 6e 3c 06 03
R 3 fc c6 c3*3 c6 fc c6 c3*5
S 3 3f 60 c0*3 60 3c 06 03*3 06 fc
T 3 ff 18*12
U 3 c3*11 63 3f
V 3 c3*7 66*2 24 3c*2 18
W 3 c3*7 db*3 ff e7 c3
X 3 c3*2 66*2 3c*2 18 3c*2 66*2 c3*2
Y 3 c3*5 63 3f 03*4 06 fc
Z 3 ff 03 06*2 0c 18*2 30 60*2 c0*2 ff
a 6 7c 06 03*2 3f 63 c3*2 63 3f
b 3 c0*3 fc c6 c3*6 c6 fc
c 6 3f 60 c0*6 60 3f
d 3 03*3 3f 63 c3*6 63 3f
e 6 3c 66 c3*2 ff c0*3 60 3f
f 3 0f 18*2 7e 18*9
g 6 3f 63 c3*6 63 3f 03*2 06 7c
h 3 c0*3 fc c6 c3*8
i 3 18 18 00 38 18*8 3c
j 3 0c 0c 00 1c 0c*11 18 70
k 3 c0*3 c3 c6 cc d8 f0 d8 cc c6 c3*2
l 3 38 18*11 0c
m 6 f6 db*9
n 6 fc c6 c3*8
o 6 3c 66 c3*6 66 3c
p 6 fc c6 c3*6 c6 fc c0*4
q 6 3f 63 c3*6 63 3f 03*4
r 6 3f 60 c0*8
s 6 7f c0*3 7c 06 03*3 fe
t 3 30*3 fc 30*7 18 0f
u 6 c3*8 63 3f
v 6 c3*4 66*2 24 3c*2 18
w 6 c3*4 db*4 7f 36
x 6 c3 66*2 3c 18*2 3c 66*2 c3
y 6 c3*8 63 3f 03*2 06 7c
z 6 ff 03 06 0c 18 30 60 c0*2 ff
0 3 3c 66 c3*2 c7 cf db f3 e3 c3*2 66 3c
1 3 0c 1c 3c 6c 0c*8 7e
2 3 3c 66 c3 03*2 06 0c 18 30 60 c0*2 ff
3 3 fc 06 03*3 06 3c 06 03*3 06 fc
4 3 c0*3 c6*6 ff 06*3
5 3 ff c0*5 fc 06 03*3 06 fc
6 3 3c 66 c0*4 fc c6 c3*3 66 3c
7 3 ff 03*2 06*2 0c*2 18*2 30*4
8 3 3c 66 c3*3 66 3c 66 c3*3 66 3c
9 3 3c 66 c3*3 63 3f 03*4 66 3c
! 3 18*9 00*2 18*2
? 3 3c 66 c3 03 06 0c 18*3 00*2 18*2
: 6 18*2 00*6 18*2
; 6 18*2 00*6 18*2 30
. 14 18*2
, 14 18*2 30
- 10 7e
_ 18 ff
+ 7 18*3 ff 18*3
= 8 ff 00*3 ff
/ 1 03*2 06*3 0c*2 18*3 30*2 60*3 c0*2
| 0 18*19
( 1 06 0c 18 30 60*9 30 18 0c 06
[ 1 7c 60*15 7c
< 5 03 06 0c 18 30 60 30 18 0c 06 03
# 3 66*3 ff 66*5 ff 66*3
% 3 03 66*2 06 0c*2 18 30*2 60 66*2 c0
* 6 18 db 7e 3c 7e db 18
" 1 66*5
' 1 18*5
^ 2 18 3c 66 c3
~ 8 32 7e 4c
@ 4 3c 66 c3 cf db*5 cf c0 60 3f
& 3 38 6c*3 38 70 d8 cf c6 c6 ce 7b 31
$ 1 18*2 7e d8*4 78 1e 1b*4 7e 18*2
{ 1 0f 18*6 30 60 30 18*6 0f
ß 3 3c 66 c6*3 cc d8 cc c6*3 c6 dc
Ø 3 3f 66 c7 c7 cf db*2 f3 e3*2 c3 66 fc
ø 6 3f 66 c7 cf db*2 f3 e3 66 fc
× 7 c3 66 3c 18 3c 66 c3
÷ 6 18*2 00*2 ff 00*2 18*2
€ 3 1f 30 60*2 fc 60*2 fc 60*3 30 1f
"""
def traces():
    tables={}
    for ligne in LATIN.strip().splitlines():
        c,y,*mots=ligne.split()
        v=[0]*int(y)
        for mot in mots:
            x,_,n=mot.partition("*")
            v.extend([int(x,16)<<1]*int(n or 1))
        assert len(v)<=20,c
        assert c not in tables
        tables[c]=v+[0]*(20-len(v))
    for a,b in zip("/([{<","\\)]}>"):
        tables[b]=[int(f"{x:010b}"[::-1],2) for x in tables[a]]
    for i,lettres in enumerate(("ÀÈÌÒÙàèìòù","ÁÉÍÓÚÝáéíóúý","ÂÊÎÔÛâêîôû",
                                 "ÃÑÕãñõ","ÄËÏÖÜŸäëïöüÿ","Åå","Çç")):
        import unicodedata
        for c in lettres:
            base=unicodedata.normalize("NFD",c)[0]
            v=tables[base].copy()
            if i==6:
                v[16:20]=[24,12,12,56]
            else:
                haut=base.isupper()
                if base=="i":
                    v[:6]=[0]*6
                accent=([[48,24],[12,24],[24,36],[50,76],[102,102],[24,36,24]][i]
                        if haut else [[48,24,12],[12,24,48],[24,60,102],[50,126,76],
                                      [102,102],[24,36,36,24]][i])
                y=max(0,(2 if haut else 5)-len(accent))
                v[y:y+len(accent)]=[x<<1 for x in accent]
            tables[c]=v
    return tables

DESSINS=traces()


def glyphe(c, donnees):
    lignes = [int.from_bytes(donnees[i:i+2],"big") >> 4 for i in range(0,48,2)]
    colonnes = [sum((x>>(11-i)&1)<<j for j,x in enumerate(lignes)) for i in range(12)]
    dx = axe(colonnes, combinations(range(1,11),2),(4,7))
    dy = axe(lignes, ((a,b,d,e) for a in range(4) for b in range(6,11)
                                        for d in range(13,18) for e in range(19,24)),(1,8,15,21))
    resultat = [sum((x>>(11-i)&1)<<(9-j) for j,i in enumerate(k for k in range(12) if k not in dx))
                for y,x in enumerate(lignes) if y not in dy]
    resultat=DESSINS.get(c,resultat)
    assert len(resultat)==20 and all(0<=x<1024 for x in resultat)
    return b"".join((x<<6).to_bytes(2,"big") for x in resultat)

def construire():
    source=(RACINE/"spleen-12x24.bin").read_bytes()
    assert len(source)==48*len(ALPHABET)
    return b"".join(glyphe(chr(c),source[48*i:48*i+48]) for i,c in enumerate(ALPHABET))

if __name__=="__main__":
    (RACINE/"spleen-10x20.bin").write_bytes(construire())
