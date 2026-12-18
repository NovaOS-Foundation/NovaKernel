#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Qualification QEMU Q35 + intel-iommu de l'image L0.

Usage : qualifier.py IMAGE SORTIE_NEUVE [--profil NOM]...
Sous le verrou QEMU commun : copie unique du magasin OVMF 5M inactif,
contrôle PK/KEK/db/dbx avant et après chaque démarrage, image en lecture
seule (copie privée par démarrage, comparée ensuite), pilotage au clavier
par QMP, captures PNG, lecture des QR, arrêt attendu par ResetSystem.
"""
import hashlib
import io
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

ICI = Path(__file__).resolve().parent
RACINE = Path("/Volumes/StudioProjects/OS-Foundation")
VERROU = RACINE / "OS-worktrees/.qualification-utilitaires-exclusive.lock"
CODE = Path("/usr/local/opt/qemu/share/qemu/edk2-x86_64-secure-code.fd")
CODE_SHA = "32807682a9e5c0e2d192ecb6077941d4be8bcfa6b9cd6e60830c3a9f48c0555a"
ARCHIVE = RACINE / "repos/NovaOS/novaOS/docs/validation/diagnostic-uefi-5m/supports.tar.gz"
ARCHIVE_SHA = "89a08e1980ebd69c2e55f8cc7aa6d6e123b1a8ce927f7dc6fbfc37f44daf3a8c"
INACTIF_SHA = "8c09b326b45951f539619b4d0f33e5e8fdbafa1cca9b173468f9df7e4a7725e0"
BASES = {"PK", "KEK", "db", "dbx"}
ADMISES = {"Boot0000", "Boot0001", "Boot0002", "Boot0003", "Boot0004", "Boot0005", "BootOrder", "Key0000",
           "Key0001", "ConIn", "ConOut", "ErrOut", "Lang", "PlatformLang", "Timeout", "MTC",
           "MemoryTypeInformation", "VarErrorFlag", "InitialAttemptOrder"} | {f"Attempt {i}" for i in range(1, 9)}
EXCEPTIONS = {"certdb": "04000000", "VendorKeysNv": "01"}

PROFILS = {
    # Q35 + VT-d émulé (remappage d'interruptions), xHCI + clé USB.
    "q35-iommu": ["-machine", "q35,smm=on,kernel-irqchip=split", "-device", "intel-iommu,intremap=on",
                  "-smp", "2", "-m", "1024"],
    # Témoin sans DMAR : l'image doit le dire et s'arrêter proprement.
    "q35-sans-iommu": ["-machine", "q35,smm=on", "-smp", "2", "-m", "1024"],
}


def h(b):
    return hashlib.sha256(b).hexdigest()


def journal(sortie, *a):
    ligne = datetime.now(timezone.utc).isoformat(timespec="seconds") + " " + " ".join(map(str, a))
    print(ligne, flush=True)
    with open(sortie / "journal.txt", "a") as f:
        f.write(ligne + "\n")


def variables(raw):
    """Variables actives EDK II authentifiées : {(nom, guid): (méta, données)}."""
    fv = struct.unpack_from("<H", raw, 0x30)[0]
    taille = struct.unpack_from("<I", raw, fv + 16)[0]
    pos, fin = fv + 28, fv + taille
    vus = {}
    while pos + 60 <= fin and raw[pos:pos + 2] == b"\xaa\x55":
        etat = raw[pos + 2]
        n, t = struct.unpack_from("<II", raw, pos + 36)
        nom = raw[pos + 60:pos + 58 + n].decode("utf-16le")
        if etat == 0x3f:
            cle = (nom, raw[pos + 44:pos + 60])
            if cle in vus:
                raise ValueError("Variable active dupliquée " + nom)
            vus[cle] = (raw[pos:pos + 40] + raw[pos + 44:pos + 60 + n], raw[pos + 60 + n:pos + 60 + n + t])
        elif nom in BASES:
            raise ValueError("Changement d'état d'une base de confiance " + nom)
        pos = (pos + 60 + n + t + 3) & ~3
    return vus


def controler_magasin(avant, apres):
    a, b = variables(avant), variables(apres)
    for cle in set(a) | set(b):
        if cle[0] in BASES and a.get(cle) != b.get(cle):
            raise ValueError("Base de confiance modifiée : " + cle[0])
    ecarts = []
    for cle in set(a) | set(b):
        if a.get(cle) == b.get(cle):
            continue
        nom = cle[0]
        if nom in EXCEPTIONS:
            if b.get(cle, (0, b""))[1].hex() != EXCEPTIONS[nom]:
                raise ValueError("Valeur hors accord : " + nom)
        elif nom not in ADMISES:
            raise ValueError("Variable hors accord : " + nom)
        ecarts.append(nom)
    bases = {n: h(d) for (n, _), (_, d) in b.items() if n in BASES}
    return sorted(ecarts), bases


class Qmp:
    def __init__(self, chemin):
        for _ in range(100):
            try:
                self.s = socket.socket(socket.AF_UNIX)
                self.s.connect(str(chemin))
                break
            except OSError:
                time.sleep(0.1)
        self.f = self.s.makefile("rwb")
        self.lire()
        self.cmd("qmp_capabilities")

    def lire(self):
        while True:
            l = self.f.readline()
            if not l:
                raise EOFError
            m = json.loads(l)
            if "event" not in m:
                return m

    def cmd(self, c, **a):
        self.f.write(json.dumps({"execute": c, "arguments": a}).encode() + b"\n")
        self.f.flush()
        r = self.lire()
        if "error" in r:
            raise RuntimeError(r)
        return r

    def touche(self, k):
        self.cmd("send-key", keys=[{"type": "qcode", "data": k}])

    def capture(self, p):
        self.cmd("screendump", filename=str(p), format="png")
        for _ in range(50):
            if p.exists() and p.stat().st_size:
                return p.read_bytes()
            time.sleep(0.1)
        raise RuntimeError("capture absente")


def demarrer(sortie, profil, image, magasin, lecteur):
    d = sortie / profil
    d.mkdir(mode=0o700)
    copie = d / "cle.img"
    shutil.copyfile(image, copie)
    os.chmod(copie, 0o400)
    avant = magasin.read_bytes()
    variables(avant)
    # Chemin de socket court (limite Unix de 104 octets).
    qmp = Path(tempfile.mkdtemp(prefix="nvl0-")) / "qmp.sock"
    cmd = ["qemu-system-x86_64", "-name", "NovaOS-L0", "-accel", "tcg", *PROFILS[profil],
           "-global", "driver=cfi.pflash01,property=secure,value=on",
           "-drive", f"if=pflash,unit=0,format=raw,readonly=on,file={CODE}",
           "-drive", f"if=pflash,unit=1,format=raw,file={magasin}",
           "-device", "qemu-xhci,id=xhci", "-drive", f"if=none,id=cle,format=raw,readonly=on,file={copie}",
           "-device", "usb-storage,bus=xhci.0,drive=cle,bootindex=1", "-device", "usb-kbd,bus=xhci.0",
           "-nic", "none", "-no-reboot", "-display", "none", "-vga", "std", "-monitor", "none",
           "-serial", f"file:{d / 'serie.log'}", "-qmp", f"unix:{qmp},server=on,wait=off"]
    (d / "commande.json").write_text(json.dumps(cmd, indent=1))
    journal(sortie, profil, "démarrage")
    p = subprocess.Popen(cmd, stdout=open(d / "qemu.out", "wb"), stderr=subprocess.STDOUT)
    res = {"profil": profil, "captures": []}
    try:
        time.sleep(1)
        q = Qmp(qmp)
        # Attendre la première page (texte jaune en haut à gauche, image stable).
        precedent, stables, debut = None, 0, time.time()
        for _ in range(150):
            time.sleep(2)
            img = q.capture(d / "attente.png")
            stables = stables + 1 if img == precedent else 0
            precedent = img
            if stables >= 3 and time.time() - debut > 20:
                break
        pages = []
        for k in range(1, 60):
            img = q.capture(d / f"E{k:02d}.png")
            pages.append(img)
            if k > 1 and img == pages[-2]:
                (d / f"E{k:02d}.png").unlink()
                pages.pop()
                break
            q.touche("right")
            time.sleep(4)
        res["pages_E"] = len(pages)
        journal(sortie, profil, "pages E", len(pages))
        # Dernière page : Entrée lance S, ExitBootServices, X.
        q.touche("ret")
        t0 = time.time()
        for k, delai in enumerate((8, 28, 48, 68)):
            time.sleep(max(0, t0 + delai - time.time()))
            q.capture(d / f"X{k + 1}.png")
        res["arret"] = p.wait(timeout=420)
        res["duree_X_s"] = round(time.time() - t0)
        journal(sortie, profil, "QEMU terminé", res["arret"], "après", res["duree_X_s"], "s")
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()
            res["arret"] = "tué"
        apres = magasin.read_bytes()
        res["magasin"] = {"avant": h(avant), "apres": h(apres)}
        res["magasin"]["ecarts"], res["magasin"]["bases"] = controler_magasin(avant, apres)
        res["cle_intacte"] = h(copie.read_bytes()) == h(image.read_bytes())
        journal(sortie, profil, "magasin", res["magasin"], "clé intacte", res["cle_intacte"])
    # Lecture des QR.
    pngs = sorted(str(x) for x in d.glob("*.png") if x.name != "attente.png")
    qr = subprocess.run([lecteur, *pngs], capture_output=True, text=True, check=True).stdout
    (d / "qr.txt").write_text(qr)
    r = subprocess.run([sys.executable, "-B", ICI / "relire.py"], input=qr, capture_output=True, text=True, check=True)
    (d / "rapports.json").write_text(r.stdout)
    rapports = json.loads(r.stdout)
    res["rapports"] = [{k: v for k, v in x.items() if k != "contenu"} for x in rapports]
    return res, rapports


def main():
    image, sortie = Path(sys.argv[1]).resolve(), Path(sys.argv[2])
    profils = sys.argv[3:] or list(PROFILS)
    sortie.mkdir(mode=0o700)
    if os.statvfs(sortie).f_bavail * os.statvfs(sortie).f_frsize < 30 << 30:
        sys.exit("Moins de 30 Gio libres")
    if h(CODE.read_bytes()) != CODE_SHA or h(ARCHIVE.read_bytes()) != ARCHIVE_SHA:
        sys.exit("Originaux OVMF différents")
    lecteur = sortie / "lire_qr"
    subprocess.run(["xcrun", "swiftc", "-O", "-module-cache-path", str(sortie / "modules"),
                    str(ICI / "lire_qr.swift"), "-o", str(lecteur)], check=True)
    shutil.rmtree(sortie / "modules", ignore_errors=True)
    proprietaire = {"proprietaire": "claude-diag-i219-l0", "pid": os.getpid(), "hote": socket.gethostname(),
                    "commande": " ".join(sys.argv)[:300],
                    "acquisition_utc": datetime.now(timezone.utc).isoformat()}
    while True:
        try:
            os.mkdir(VERROU)
            break
        except FileExistsError:
            journal(sortie, "attente du verrou QEMU commun")
            time.sleep(15)
    (VERROU / "owner.json").write_text(json.dumps(proprietaire))
    journal(sortie, "verrou acquis")
    resultat = {"image": h(image.read_bytes()), "code": CODE_SHA, "magasin_original": INACTIF_SHA, "profils": []}
    magasin = sortie / "inactif" / "admission.fd"
    try:
        with tarfile.open(fileobj=io.BytesIO(ARCHIVE.read_bytes()), mode="r:gz") as t:
            ref = t.extractfile("inactif.fd").read()
        if h(ref) != INACTIF_SHA:
            raise SystemExit("Original 5M inactif différent")
        magasin.parent.mkdir(mode=0o700)
        magasin.write_bytes(ref)
        journal(sortie, "copie unique du magasin inactif créée")
        for profil in profils:
            res, rapports = demarrer(sortie, profil, image, magasin, lecteur)
            resultat["profils"].append(res)
    finally:
        if magasin.exists():
            resultat["magasin_final"] = h(magasin.read_bytes())
            magasin.unlink()
            magasin.parent.rmdir()
            journal(sortie, "copie du magasin retirée")
        resultat["originaux_apres"] = {"code": h(CODE.read_bytes()) == CODE_SHA,
                                       "archive": h(ARCHIVE.read_bytes()) == ARCHIVE_SHA}
        if json.loads((VERROU / "owner.json").read_text()) == proprietaire:
            (VERROU / "owner.json").unlink()
            VERROU.rmdir()
            journal(sortie, "verrou libéré")
        else:
            journal(sortie, "verrou modifié par un tiers : non retiré")
        (sortie / "resultat.json").write_text(json.dumps(resultat, indent=1, ensure_ascii=False))
    print(json.dumps(resultat, indent=1, ensure_ascii=False))


if __name__ == "__main__":
    main()
