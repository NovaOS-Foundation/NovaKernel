# NovaKernel · Extraction 04A · 8 décembre 2026

[English](README.en.md) · [Recette commune](replay.md) · [Empreintes](SHA256SUMS)

**Décision proposée à la MOE** — accepter l’extraction des sources et leur équivalence pour les deux constructions ordinaires. Le noyau complet dépend toujours de l’assemblage système. Le script historique 5U échoue au contrôle de forme sur les deux arbres. Aucun raccordement de production, retrait, démarrage invité ou essai physique n’a eu lieu.

## Frontière et dépendances

Le [verrou](source.lock.json) fixe NovaOS `f1b0373a5811287064add8238c3b1483e42e60bd`, la projection Kernel `67872ae0c6697a20c015f500b5dd838fb9d63550`, son arbre `ecf99cd50335dad6584640056541587f05f895fa`, les trois composants et les verrous Cargo. L’[inventaire](inventory.json) donne chemin, mode, objet, taille, SHA-256 et rôle. Les commits de livraison ajoutent les outils et preuves hors projection.

| Autorité proposée | Contenu et dépendances |
|---|---|
| NovaKernel | Les 236 fichiers de `novaOS/kernel/` couvrent HAL, assembleur des deux ISA, mémoire, interruptions, exceptions, SMP, ordonnancement, processus, IPC, validation des capacités, courtage matériel, édition de liens et construction. Aucun changement de contenu ou de mode. |
| NovaKernel, VT-d | Les 15 fichiers de `boot/diagnostic-5u/` et le seul `boot/diagnostic-5e/topologie5i.rs` complètent les 252 entrées. Le manifeste 5U définit son propre workspace sans dépendance Cargo externe. Son verrou, ses tests, son README et sa recette restent ensemble. La dernière étape ABI de cette recette nécessite le système. |
| NovaSDK | Le verrou existant restitue 123 entrées, dont contrats ABI, génération et clients. Les imports Rust relatifs restent utilisables. Aucune seconde définition des sélecteurs. |
| NovaOS | Workspace, profil panic, verrou racine, configuration Cargo, chaîne, Make, assemblage, diagnostics restants, recettes système, services et pilotes utilisateur. NovaCoreUtils fournit les commandes migrées et NovaFS le moteur. Ces composants restent à leurs révisions verrouillées. CUT expérimental reste hors profil ordinaire. |

Sous `novaOS/`, `kernel/build.rs` conserve sa responsabilité mixte. Il lit notamment les contrats instances et installation, invoque des constructions utilisateur et produit le catalogue incorporé avant édition de liens. Les services, programmes Ring 3, outils de compilation et interfaces clientes gardent leurs propriétaires actuels. Le graphe va des contrats et entrées verrouillées vers les objets utilisateur puis le noyau. Aucun composant amont n’a besoin du noyau final pour fournir ses sources. L’assembleur externe se place au-dessus de ce graphe. Déplacer simplement le constructeur introduirait un risque de cycle ou de modification des profils.

Le [registre des dépendances](evidence/dependencies.json) sépare les chemins observés dans les fichiers de dépendances, les chemins Rust littéraux externes et les mentions dans les recettes. Un répertoire surveillé ne démontre pas la lecture de chacun de ses fichiers. Les 43 occurrences externes repérées comprennent 12 accès SDK et 31 chemins NovaOS, notamment démarrage, protocoles et fichiers conditionnels. Le relevé statique ne résout pas toutes les constructions dynamiques.

La crate 5U est liée sur x86_64. Les usages incluent `hardware/physical_dma`, `admission_a8` et `memory/mmio_passif` selon le profil. Le diagnostic 5W la consomme aussi. Le fichier 5I est réutilisé par 5E (entrée, phase et essai passif), le lecteur 5I, 5U, 5W (entrée, Ethernet et essai PCI) et le banc `vtd_collectes`. La préparation A8 lit aussi des sources 5U directement. Une seule restitution à leur chemin historique suffit. Aucune API publique ajoutée.

Les neuf entrées d’accompagnement conservent MIT, les notices et leurs attributs. La licence racine reproduit la licence MIT originale. Conserver notamment l’attribution BSD de Spleen. Les notices ne sont pas superposées aux fichiers de l’intégrateur ou du SDK. Les 30 archives tierces du verrou Cargo système ont été vérifiées par empreinte. Le registre transcrit leurs licences déclarées, y compris les dépendances optionnelles. Les sources tierces ne sont pas redistribuées ici en bloc. Toute distribution binaire doit revoir les obligations des dépendances effectivement liées.

## Historique et restauration

La [correspondance](history.json) couvre les 628 ancêtres, tête comprise. Avant la réorganisation `3294ebf48849de02b97e57b6990205ed66b891dd`, le préfixe novaOS est rétabli. La projection par chemins conserve aussi les anciens fichiers de ces sous-arbres. Les 213 commits projetés conservent auteurs, commetteurs, dates, encodage applicable et messages. Les 415 états inchangés pointent vers leur ancêtre projeté. Les parents redondants sont réduits par ascendance. Les éventuelles signatures originales restent vérifiables dans NovaOS seulement. Les arbres, parents et métadonnées ont été contrôlés et une seconde extraction a reproduit la pointe et la table à l’octet près.

La restauration sur volume distinct a réutilisé les sauvegardes antérieures et un complément chiffré de 177 objets. Contrôle strict Git réussi sur 120 références durables, dix états de travail, 1 116 commits dont 86 privés et 27 469 objets attendus. Les références techniques éphémères de session restent hors de ce décompte. Hors ascendance publiée de la base, 33 commits touchent les chemins recherchés, dont un privé. Leurs références restent dans le dispositif de reprise privé. Aucun historique suspendu publié séparément. La procédure privée restaure dans une destination neuve, vérifie les empreintes, les ensembles et les index. La clé reste sur le Mac. Les chiffres publics attestent le contrôle effectué et ne permettent pas de restaurer les données privées à eux seuls.

## Qualification différentielle

| Contrôle | AArch64 | x86_64 |
|---|---:|---:|
| Entrées du fichier de dépendances, dont Kernel | 173 dont 104 | 192 dont 120 |
| Produits ordinaires comparés octet par octet | 55/55 | 57/57 |
| Parmi eux, produits historiques 03C et bibliothèque de workspace | 42 + 1 | 42 + 1 |
| Tests hôte 5U séparés | 45/45 natifs | 45/45 Rosetta |
| Structures C mesurées sur la cible | 16 | 16 |

Les [produits et entrées](evidence/comparison.json) incluent les deux noyaux ELF vérifiés et les bibliothèques de dépendances, y compris les chemins pouvant désigner un même produit. Les 84 témoins historiques et deux bibliothèques correspondent aussi aux empreintes 03C. Deux constructions neuves au même chemin ont isolé le changement d’origine des sources. Le contrôle final a été rejoué après extension de la vérification à 8 055 fichiers. Les neuf tests ABI, les cinq tests des fiches, les 48 sélecteurs et les [dispositions](evidence/layouts.json) sont conformes. Voir le [registre](evidence/registry.txt), les [mesures](evidence/qualification.json) et les [reçus Kernel](evidence/receipt.json) et [système](evidence/system.json).

Les [19 scénarios](evidence/gates.json) comptent trois succès et seize refus avant Make. Ils couvrent notamment l’objet absent malgré sa copie dans NovaOS, le faux blob, le mauvais dépôt, les liens, le mode, les chemins supplémentaires et le reçu. Les contrôles supposent des outils et un poste de confiance, une destination privée sans écrivain concurrent et des caches préinstallés. Ils ne constituent pas une défense contre un hôte compromis. L’appel Make ou Cargo direct ne porte pas la nouvelle vérification Kernel.

**Réserve 5U acceptée par la MOE.** La recette intégrale sort avec le code 1 sur les deux arbres. Les 25 écarts rustfmt de lib.rs et tests.rs donnent le même diagnostic normalisé. Aucun reformatage. Les essais suivants ont été exécutés séparément. Les deux exécutables Darwin et les trois bibliothèques sans bibliothèque standard, dont x86_64 UEFI, sont identiques à chemin constant. [Empreintes et tests nominatifs](evidence/five.json).

La comparaison concerne le profil ordinaire. Les 67 déclarations de fonctionnalités restent identiques. Les combinaisons expérimentales, les coupures, les démarrages et les essais matériels ne sont pas requalifiés. Les sources et produits comparables identiques ne justifiaient pas un nouvel essai d’exécution invité. Les empreintes restent sensibles aux chemins et aux outils. Le registre utilise Apple Clang 21 pour éviter l’écart d’en-têtes libc++ Homebrew préexistant. Les deux anciens ELF SDK 0.2.0 restent non reproduits. Le gel de 33bfa7c6 et la fermeture A8 demeurent.

## Suite soumise à revue

Après décision distincte, ajouter à NovaOS un quatrième verrou qui désigne la livraison Kernel exacte, la projection, les arbres et l’inventaire. Importer les seules 252 entrées depuis Git avant compilation et publier le reçu en dernier. Garder les chemins 5I et 5U pour tous les lecteurs, vérifier les profils affectés et séparer le retrait ultérieur. Ne pas rendre le futur intégrateur dépendant de l’outil de preuve figé sur sa propre ancienne révision. Pour revenir en arrière aujourd’hui, utiliser l’assemblage historique à la base indiquée. Aucun changement à inverser dans NovaOS.
