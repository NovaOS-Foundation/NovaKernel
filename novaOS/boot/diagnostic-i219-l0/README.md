# Diagnostic passif L0 · I219-V du Dynabook TECRA A50-J

Lot L0 du plan d'admission de l'I219-V13 (`OS-build/NovaDrivers/admission-i219-dynabook/PLAN.md`, hors dépôt). C'est une application UEFI x86_64 autonome : pas de noyau NovaOS, pas d'allocateur, aucun pilote. Choix de Théo du 18 décembre 2026 : démarrage passif autorisé sur le Dynabook depuis une clé USB. A8 reste fermé pour tout essai actif.

## Ce qui est lu

Toutes les lectures se font en lecture seule. Aucune n'écrit dans un registre de périphérique, une variable ou un support.

| Phase | Moment | Contenu |
|---|---|---|
| E | Entrée de l'application, services de démarrage actifs | DMAR et MCFG brutes, registres VT-d de chaque DRHD, configuration de 00:00.0, 00:1f.0, 00:1f.5, 00:1f.6, 00:16.0 et 00:1d.0, inventaire PCI, CPUID, MSR annoncés, SMBIOS 0 et 1, SecureBoot/SetupMode/AuditMode/DeployedMode |
| S | Après GetMemoryMap, juste avant ExitBootServices | Registres VT-d de chaque DRHD |
| X | Juste après ExitBootServices | Registres VT-d de chaque DRHD |

Registres VT-d lus : VER, CAP, ECAP, GSTS, RTADDR, FSTS, FECTL, PMEN, PLMBASE, PLMLIMIT, PHMBASE, PHMLIMIT, IQH, IQT, IQA, IRTA, et jusqu'à quatre FRCD (lus, jamais acquittés). GCMD, CCMD, IOTLB et les registres d'invalidation ne sont jamais touchés.

Pour 00:1f.6, l'image lit uniquement l'espace de configuration : aucun accès au BAR0, COMMAND inchangé, aucun changement d'état D. Les MSR ne sont lus que s'ils sont annoncés par CPUID (IA32_FEATURE_CONTROL si VMX/SMX, MTRRCAP si MTRR, SMRR si MTRRCAP.SMRR).

La phase X n'a lieu qu'après une touche Entrée sur la dernière page. Échap éteint sans phase X. Après la sortie EFI, les pages défilent toutes les 20 s et ResetSystem(Shutdown) intervient au bout de 240 s.

## Format NVL0

Charge : `NVL0`, version 1, genre (1 pour le relevé E, 2 pour S/X), puis des TLV (type u8, longueur u16 LE). Le décodage de référence est [relire.py](outils/relire.py).

Trame QR alphanumérique : `NVL0` + genre (1 chiffre) + indice (2) + total (2) + 16 hexadécimaux du SHA-256 de la charge, puis Base45 (RFC 9285) d'un morceau de 450 octets. Le morceau est blanchi par un XOR xorshift32 public (graine `0x4E564C30 ^ (genre << 8 | indice)`) pour éviter les motifs réguliers que Vision refuse. Le SHA-256 complet de chaque charge figure aussi en clair sur l'écran.

## Construire

Depuis ce dossier, avec la chaîne rustup stable et les crates déjà présentes en cache (hors ligne) :

```sh
W=/chemin/neuf/hors/depot
RUSTC=$(rustup which --toolchain stable rustc) CARGO_TARGET_DIR=$W/cargo \
  $(rustup which --toolchain stable cargo) build --offline --release --target x86_64-unknown-uefi
python3 -B construire_image.py $W/cargo/x86_64-unknown-uefi/release/diagnostic-i219-l0.efi $W/novaos-diag-i219-l0.img
```

L'exécutable est reproductible : `.cargo/config.toml` passe `/Brepro` et `/DEBUG:NONE` à lld-link. Deux constructions dans deux dossiers cibles distincts ont donné les mêmes octets, pour l'EFI comme pour l'image. L'image est une GPT avec une ESP FAT32 de 63 Mio. Elle est déterministe : identifiants dérivés du SHA-256 de l'EFI, dates fixes.

## Qualifier sous QEMU

```sh
python3 -B outils/qualifier.py IMAGE SORTIE_NEUVE
```

Le script prend le verrou QEMU commun. Il crée la copie unique du magasin OVMF 5M inactif à partir de `supports.tar.gz` de NovaOS, dont l'empreinte est vérifiée. Il contrôle PK, KEK, db et dbx avant et après chaque démarrage et limite les autres écarts aux variables admises. Chaque démarrage reçoit une copie de la clé en lecture seule, comparée ensuite. Le script pilote les pages par QMP, capture chaque page, décode les QR avec Vision ([lire_qr.swift](outils/lire_qr.swift)) puis retire la copie du magasin et libère le verrou, y compris en cas d'échec.

Profils : `q35-iommu` (Q35, SMM, `intel-iommu,intremap=on`, xHCI et clé USB) et `q35-sans-iommu` (témoin sans DMAR). Le firmware est `edk2-x86_64-secure-code.fd` de QEMU 11.1.4.

Le relevé et la procédure physique se trouvent dans `OS-build/NovaDrivers/admission-i219-dynabook/L0/`.

## Licences

Code du dossier : MIT. Dépendances liées à l'exécutable : r-efi 6.0.0 (choisie sous MIT, [notice](../../licenses/r-efi.txt)), qrcodegen-no-heap 1.8.1 (MIT, [notice](../../licenses/qrcodegen-no-heap.txt)) et font8x8 0.3.1 (MIT, [notice](../../licenses/font8x8.txt)). Le SHA-256 est implémenté localement ([sha256.rs](src/sha256.rs)).

## Qualification QEMU du 18 décembre 2026

Image `novaos-diag-i219-l0.img`, SHA-256 `207c4cd3287567b843076271b4c65bb63f3de743798374bdc6d07ef6a96ceb09`. `BOOTX64.EFI`, SHA-256 `1e9b8181e97443a46dd1c8594d429a8df9e4be059897dcf342366ff8a67fe9dc`. QEMU 11.1.4 TCG, `edk2-x86_64-secure-code.fd` (`32807682…`), copie unique du magasin 5M inactif (`8c09b326…`).

| Profil | Pages E | Phase X | Arrêt | Rapports QR | Magasin |
|---|---|---|---|---|---|
| `q35-iommu` | 8 | ExitBootServices réussi, X 12 ms après S | ResetSystem, code QEMU 0, 240 s après X | E 3/3 et S/X 1/1, SHA-256 conformes | PK, KEK, db, dbx inchangés. Écarts limités aux variables admises, `certdb=04000000`, `VendorKeysNv=01` |
| `q35-sans-iommu` | 8 | idem, « DMAR ABSENTE » affichée | idem | idem | idem (seul `MTC` change) |

La clé, en lecture seule, est restée identique à l'image après chaque démarrage. Le magasin a été retiré et le verrou libéré. Le rapport E décodé contient la DMAR de QEMU (1 DRHD `fed90000`, drapeaux `1`), les registres VT-d E/S/X, 00:00.0 et 00:1f.0, et l'inventaire PCI. Les fonctions 00:1f.5, 00:1f.6, 00:16.0 et 00:1d.0 sont absentes sous Q35. La lecture d'une I219 réelle n'est donc pas exercée ici.

Note sur les QR : pendant la campagne, le lecteur alors compilé (Vision seul) a manqué la trame E 1/3 des deux profils (`resultat.json`). Vision échoue ici de façon intermittente (« E5RT »). Le lecteur actuel essaie toutes les révisions, en CPU seul puis par défaut, ajoute CIDetector, des recadrages et des réductions. Relu ensuite sur les mêmes captures, il a reconstitué les quatre rapports complets et intègres (`relecture-qr.json`). Ces captures ne remplacent pas une photo d'écran réelle.

Aucun essai physique n'a eu lieu. Le démarrage passif sur le Dynabook suit `OS-build/NovaDrivers/admission-i219-dynabook/L0/PROCEDURE.md`.
