# Reproduction hors ligne / Offline replay

FR — Exécuter depuis une livraison vérifiée de NovaKernel. Utiliser des dépôts locaux de confiance, des chemins physiques absolus sans espaces et une destination neuve privée sous OS-build. OS désigne une copie de référence NovaOS à la révision indiquée, avec historique complet pour les tests du registre. Ne pas déplacer un checkout personnel. SDK désigne la livraison qualifiée avec ses outils. Les autres dépôts doivent contenir les objets des [verrous](source.lock.json). Aucun téléchargement dans la recette.

EN — Start in a verified NovaKernel delivery. Use trusted local repositories, absolute physical paths without spaces and a fresh private destination under OS-build. OS is a reference checkout at the stated commit with complete history for registry checks. Leave personal checkouts alone. SDK is the qualified release with tools. Other repositories must contain the [pinned objects](source.lock.json). No downloads are part of this procedure.

FR — Préinstaller les [versions mesurées](evidence/qualification.json), le cache Cargo complet, les cibles Rust ci-dessous, les outils Apple et Rosetta. Maintenir 30 Gio libres au-delà du pic. Un seul écrivain, aucun remplacement concurrent, aucun cache de cible préexistant. Les outils de preuve ne constituent pas une isolation réseau ou une signature. Vérifier le commit de livraison sur un canal de confiance avant le manifeste.

EN — Preinstall the [recorded tools](evidence/qualification.json), full Cargo cache, Rust targets below, Apple tools and Rosetta. Keep 30 GiB free beyond peak usage. Use a single writer, no concurrent replacements and fresh target directories. Evidence tools provide neither network isolation nor signatures. Authenticate the delivery revision independently before checking the manifest.

## Assemblage et comparaison / Assembly and comparison

Définir OS, SDK, FS, UTILS et BUILD dans le shell. BUILD est OS-build. / Set OS, SDK, FS, UTILS and BUILD in the shell. BUILD denotes OS-build.

```sh
set -eu
: "${OS:?}" "${SDK:?}" "${FS:?}" "${UTILS:?}" "${BUILD:?}"
K=$(pwd -P)
PY=$(command -v python3)
base=f1b0373a5811287064add8238c3b1483e42e60bd
test "$(git -C "$OS" rev-parse HEAD)" = "$base"
test "$(git -C "$SDK" rev-parse HEAD)" = df8e59aafca7ca75aa57413f09644721fd7a99ec
shasum -a 256 -c migration/SHA256SUMS
df -k "$BUILD"
work=$(mktemp -d "$BUILD/kernel04.XXXXXXXX")
out="$work/assembly"
export TMPDIR="$work/" NOVAOS_TMPDIR="$work" PYTHONDONTWRITEBYTECODE=1
export CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0 GIT_NO_LAZY_FETCH=1 GIT_NO_REPLACE_OBJECTS=1
unset MAKEFLAGS GNUMAKEFLAGS MAKEFILES CARGO_TARGET_DIR RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
unset RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
make -C "$OS/novaOS" assemble ASSEMBLY="$out" COREUTILS_REPO="$UTILS" NOVAFS_REPO="$FS" NOVASDK_REPO="$SDK"
for arch in aarch64 x86_64; do
    make -j8 -C "$out/novaOS" ARCH="$arch" kernel
done
mv "$out" "$work/reference"
"$PY" -IB tools/assemble.py assemble "$out" --os "$OS" --sdk "$SDK" --fs "$FS" --utils "$UTILS"
"$PY" -IB tools/assemble.py check "$out" --os "$OS"
for arch in aarch64 x86_64; do
    "$PY" -IB tools/assemble.py build "$out" --os "$OS" --arch "$arch"
done
"$PY" -IB tools/compare.py "$work/reference" "$out" "$out" > "$work/comparison.json"
"$PY" -IB tools/test_assembly.py --work "$work" --os "$OS" --sdk "$SDK" --fs "$FS" --utils "$UTILS" > "$work/gates.json"
cmp migration/evidence/gates.json "$work/gates.json"
make -j8 -C "$out/novaOS" abi-check
PATH="/usr/bin:$PATH" "$PY" -B "$out/components/check_sdk_registry.py" "$OS"
PATH="/usr/bin:$PATH" "$PY" -B "$SDK/tools/layout.py" "$out/novaOS" > "$work/layouts.json"
cmp "$SDK/migration/layouts.json" "$work/layouts.json"
```

FR — Le témoin lit le constructeur NovaOS vérifié à sa révision. La substitution exclut du tar système les 252 chemins Kernel et les entrées SDK avant matérialisation. Les objets des quatre composants sont lus localement. Le contrôle réempreinte commits et arbres Kernel et NovaOS, vérifie les blobs Kernel par SHA-256 et compare le contenu assemblé avant Make parallèle. Le reçu système arrive en dernier. Abandonner toute destination interrompue. Le contrôle agrégé utilise le SHA-256 du JSON compact trié, chemin relatif vers paire mode Git et SHA-256. Il exclut les deux reçus contrôlés séparément et les sorties novaOS/target et novaOS/build. Aucun verrou de publication n’est déduit de HEAD. La présence des objets exacts est déterminante, même avec un checkout modifié. Employer le lanceur externe pour chaque construction qualifiée.

EN — The control uses the checked NovaOS assembler at its pinned revision. The overlay excludes the 252 Kernel paths and SDK entries from the system tar before materialisation. It reads all four components locally, rehashes Kernel and NovaOS commits and trees, checks Kernel blobs by SHA-256 and checks assembled inputs before parallel Make. The system receipt lands last. Discard interrupted destinations. The aggregate hashes sorted compact JSON mapping relative paths to Git mode and SHA-256 pairs. It excludes both separately checked receipts and generated novaOS/target and novaOS/build. HEAD does not select component versions. Exact objects count even with dirty checkouts. Use the external wrapper for each qualified build.

FR — Comparer les résultats à [comparison.json](evidence/comparison.json). Le troisième argument est le chemin initial commun aux deux constructions. Une divergence dans la paire arrête le comparateur. Examiner séparément chaque liste differences_vs_03C, vide lors de cette qualification au chemin historique. Un autre chemin peut modifier les empreintes des deux côtés. Suspendre toute décision en présence d’une différence inexpliquée.

EN — Inspect [comparison.json](evidence/comparison.json). Argument three is the original common build path. Pair mismatches stop the comparator. Review every differences_vs_03C list separately. They were empty at the historical path. A different path can change both sides. Unexplained differences block acceptance.

## 5U

FR — La première boucle est une mesure de l’échec connu. Elle exige le code 1 et le diagnostic exact après remplacement du chemin de chaque racine par ASSEMBLY. Aucun autre échec n’est admis. Le programme séparé compare ensuite deux copies successives des 16 entrées 5U et 5I, extraites par objet au même emplacement. Il ne modifie pas la recette historique et ne transforme pas son échec en succès.

EN — The first loop measures the known failure. It requires exit 1 and the exact diagnostic after replacing each root path with ASSEMBLY. No other failure is accepted. The separate program then compares successive copies of the 16 entries from 5U and 5I at one location using Git objects. It leaves the original recipe and its failing verdict intact.

```sh
for side in reference assembly; do
    root="$work/$side"
    rc=0
    sh "$root/novaOS/boot/diagnostic-5u/qualifier.sh" > "$work/$side.fmt" 2>&1 || rc=$?
    test "$rc" = 1
    "$PY" -IB - "$root" "$work/$side.fmt" <<'PY'
import hashlib, json, pathlib, sys
data = pathlib.Path(sys.argv[2]).read_bytes().replace(sys.argv[1].encode(), b"ASSEMBLY")
expected = json.loads(pathlib.Path("migration/evidence/qualification.json").read_bytes())["format_check"]
if hashlib.sha256(data).hexdigest() != expected["normalized_sha256"]:
    raise SystemExit("unexpected diagnostic")
PY
done
"$PY" -IB tools/check_5u.py --os "$OS" --work "$work" > "$work/five.json"
```

Options exactes / Exact options (exécutées par les deux outils respectifs / run by the respective tools)

```sh
d=novaOS/boot/diagnostic-5u
rustup run stable rustfmt --check --edition 2024 --config skip_children=true "$d/lib.rs" "$d/permissions.rs" "$d/tests.rs"
# check_5u.py, TARGET = aarch64-apple-darwin / x86_64-apple-darwin
rustup run stable rustc --edition 2024 --test -D warnings --target "$TARGET" "$d/lib.rs" -o "$TARGET"
lipo -verify_arch "$MODE" "$TARGET"
/usr/bin/arch "-$MODE" "$PWD/$TARGET" --test-threads=1
# TARGET = x86_64-unknown-uefi / x86_64-unknown-none / aarch64-unknown-none-softfloat
RUSTC="$(rustup which --toolchain stable rustc)" RUSTFLAGS="-D warnings" rustup run stable cargo build --release --locked --offline --manifest-path "$d/Cargo.toml" --target-dir "$PWD/cargo" --target "$TARGET"
```

MODE vaut arm64 ou x86_64. Les [cinq empreintes](evidence/five.json) identifient cette paire. Comparer à chemin constant au sein du rejeu. / MODE is arm64 or x86_64. The [five digests](evidence/five.json) identify this pair. Compare at constant paths within each replay.

## Historique / History

```sh
"$PY" -IB migration/verify_history.py "$OS"
"$PY" -IB migration/project.py "$OS" "$work/projected" "$work/map.json"
cmp migration/history.json "$work/map.json"
test "$(git -C "$work/projected" rev-parse main)" = 67872ae0c6697a20c015f500b5dd838fb9d63550
git -C "$work/projected" fsck --full --strict
df -k "$BUILD"
```

Conserver les relevés utiles puis retirer uniquement ses intermédiaires vérifiés libres. / Preserve useful evidence, then remove only your own unused intermediates.
