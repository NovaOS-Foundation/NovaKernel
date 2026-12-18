#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Image USB amorçable L0 : GPT + ESP FAT32 contenant EFI/BOOT/BOOTX64.EFI.

Construction déterministe dans un fichier ordinaire neuf : identifiants
dérivés du SHA-256 de l'EFI, dates fixes, aucun outil de formatage ni
périphérique système. Usage : construire_image.py BOOTX64.EFI sortie.img
"""
import hashlib
import struct
import sys
import uuid
import zlib
from pathlib import Path

SECTEUR = 512
TOTAL = 64 * 1024 * 1024 // SECTEUR          # 131072 secteurs
DEBUT = 2048                                  # partition alignée 1 Mio
FIN = TOTAL - 34                              # dernier LBA utilisable
RESERVES = 32
DATE = ((2026 - 1980) << 9) | (12 << 5) | 18  # 18/12/2026
HEURE = 8 << 11
ESP_TYPE = uuid.UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b")


def crc(b):
    return zlib.crc32(b) & 0xFFFFFFFF


def entree(nom, attr, cluster, taille):
    assert len(nom) == 11
    return struct.pack("<11sBBBHHHHHHHI", nom, attr, 0, 0, HEURE, DATE, DATE,
                       cluster >> 16, HEURE, DATE, cluster & 0xFFFF, taille)


def fat32(efi, texte, nb):
    """Volume FAT32 de nb secteurs, 1 secteur par cluster."""
    fatsz = 1
    while True:
        clusters = (nb - RESERVES - 2 * fatsz)
        besoin = -(-((clusters + 2) * 4) // SECTEUR)
        if besoin <= fatsz:
            break
        fatsz = besoin
    assert 65525 <= clusters < 0x0FFFFFF5, clusters
    vol = bytearray(nb * SECTEUR)
    serie = int.from_bytes(hashlib.sha256(efi).digest()[:4], "little")
    bpb = struct.pack("<3s8sHBHBHHBHHHII", b"\xEB\x58\x90", b"NOVAOS  ", SECTEUR, 1,
                      RESERVES, 2, 0, 0, 0xF8, 0, 63, 255, DEBUT, nb)
    bpb += struct.pack("<IHHIHH12sBBBI11s8s", fatsz, 0, 0, 2, 1, 6, bytes(12), 0x80, 0, 0x29,
                       serie, b"NOVAOS L0  ", b"FAT32   ")
    boot = bytearray(SECTEUR)
    boot[:len(bpb)] = bpb
    boot[510:512] = b"\x55\xAA"
    # Clusters : 2 racine, 3 EFI, 4 BOOT, puis fichiers contigus.
    n_efi = -(-len(efi) // SECTEUR)
    n_txt = -(-len(texte) // SECTEUR)
    c_efi, c_txt = 5, 5 + n_efi
    libre_premier = c_txt + n_txt
    fsinfo = bytearray(SECTEUR)
    struct.pack_into("<I", fsinfo, 0, 0x41615252)
    struct.pack_into("<III", fsinfo, 484, 0x61417272, clusters - (libre_premier - 2), libre_premier)
    fsinfo[510:512] = b"\x55\xAA"
    for base in (0, 6):
        vol[base * SECTEUR:(base + 1) * SECTEUR] = boot
        vol[(base + 1) * SECTEUR:(base + 2) * SECTEUR] = fsinfo
    fat = bytearray(fatsz * SECTEUR)
    struct.pack_into("<III", fat, 0, 0x0FFFFFF8, 0x0FFFFFFF, 0x0FFFFFFF)
    struct.pack_into("<II", fat, 12, 0x0FFFFFFF, 0x0FFFFFFF)
    for debut, n in ((c_efi, n_efi), (c_txt, n_txt)):
        for k in range(n):
            suivant = debut + k + 1 if k + 1 < n else 0x0FFFFFFF
            struct.pack_into("<I", fat, (debut + k) * 4, suivant)
    for i in range(2):
        a = (RESERVES + i * fatsz) * SECTEUR
        vol[a:a + len(fat)] = fat
    donnees = RESERVES + 2 * fatsz

    def cluster(c, contenu):
        a = (donnees + c - 2) * SECTEUR
        vol[a:a + len(contenu)] = contenu

    cluster(2, entree(b"NOVAOS L0  ", 0x08, 0, 0) + entree(b"EFI        ", 0x10, 3, 0)
            + entree(b"NOVAL0  TXT", 0x21, c_txt, len(texte)))
    cluster(3, entree(b".          ", 0x10, 3, 0) + entree(b"..         ", 0x10, 0, 0)
            + entree(b"BOOT       ", 0x10, 4, 0))
    cluster(4, entree(b".          ", 0x10, 4, 0) + entree(b"..         ", 0x10, 3, 0)
            + entree(b"BOOTX64 EFI", 0x21, c_efi, len(efi)))
    for c, contenu in ((c_efi, efi), (c_txt, texte)):
        cluster(c, contenu)
    return bytes(vol)


def gpt(img, efi):
    graine = hashlib.sha256(b"NovaOS L0 GPT" + hashlib.sha256(efi).digest()).digest()
    disque = uuid.UUID(bytes=graine[:16], version=4)
    part = uuid.UUID(bytes=graine[16:], version=4)
    nom = "NovaOS L0 diagnostic".encode("utf-16-le").ljust(72, b"\0")
    ent = struct.pack("<16s16sQQQ72s", ESP_TYPE.bytes_le, part.bytes_le, DEBUT, FIN, 0, nom)
    table = ent.ljust(128 * 128, b"\0")
    mbr = bytearray(SECTEUR)
    struct.pack_into("<B3sB3sII", mbr, 446, 0, b"\x00\x02\x00", 0xEE, b"\xFF\xFF\xFF", 1,
                     min(TOTAL - 1, 0xFFFFFFFF))
    mbr[510:512] = b"\x55\xAA"
    img[:SECTEUR] = mbr

    def entete(actuel, autre, lba_table):
        h = struct.pack("<8sIIIIQQQQ16sQIII", b"EFI PART", 0x00010000, 92, 0, 0, actuel, autre,
                        34, FIN, disque.bytes_le, lba_table, 128, 128, crc(table))
        h = h[:16] + struct.pack("<I", crc(h)) + h[20:]
        return h.ljust(SECTEUR, b"\0")

    img[SECTEUR:2 * SECTEUR] = entete(1, TOTAL - 1, 2)
    img[2 * SECTEUR:34 * SECTEUR] = table
    img[(TOTAL - 33) * SECTEUR:(TOTAL - 1) * SECTEUR] = table
    img[(TOTAL - 1) * SECTEUR:] = entete(TOTAL - 1, 1, TOTAL - 33)


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    efi = Path(sys.argv[1]).read_bytes()
    sortie = Path(sys.argv[2])
    if sortie.exists():
        sys.exit("Sortie existante : refus")
    if efi[:2] != b"MZ":
        sys.exit("EFI PE attendu")
    texte = ("NovaOS diagnostic I219 L0 v1\r\nBOOTX64.EFI SHA-256 "
             + hashlib.sha256(efi).hexdigest() + "\r\nReleve passif, lecture seule.\r\n").encode()
    img = bytearray(TOTAL * SECTEUR)
    gpt(img, efi)
    nb = FIN - DEBUT + 1
    img[DEBUT * SECTEUR:(DEBUT + nb) * SECTEUR] = fat32(efi, texte, nb)
    with open(sortie, "xb") as f:
        f.write(img)
    print(hashlib.sha256(img).hexdigest(), sortie.name)


if __name__ == "__main__":
    main()
