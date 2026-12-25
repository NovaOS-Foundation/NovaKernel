//! Protections des programmes utilisateur, exigées à la construction.
//!
//! Le noyau marque « gardées » (bit GP) toutes les pages exécutables d'EL0 dès
//! que le cœur connaît BTI. Un saut indirect doit alors arriver sur une
//! pastille : un programme compilé sans elle est tué au premier appel par
//! pointeur. L'écart est invisible sur un cœur plus ancien, d'où ce refus.
use std::{env, fs, path::{Path, PathBuf}, process::Command};

/// Options Rust communes à toutes les crates d'un programme ARM, `core` compris.
/// L'éditeur de liens refuse tout objet, Rust, C, C++ ou assembleur, sans BTI.
pub const ARM: [&str; 2] = ["-Zbranch-protection=bti,pac-ret", "-Clink-arg=-zbti-report=error"];
/// Équivalent pour les objets C et C++.
pub const ARM_C: &str = "-mbranch-protection=bti+pac-ret";

/// Compile `core`, `alloc` et `compiler_builtins` avec les pastilles et renvoie
/// une racine de bibliothèques. Celles distribuées avec Rust n'en portent pas.
pub fn racine_arm(out: &Path, target: &str) -> PathBuf {
    let projet = out.join("coeur-arm");
    fs::create_dir_all(&projet).unwrap();
    for (nom, contenu) in [
        ("Cargo.toml", "[workspace]\n[package]\nname = \"coeur-arm\"\nversion = \"0.0.0\"\nedition = \"2024\"\n[lib]\npath = \"lib.rs\"\n"),
        ("Cargo.lock", "version = 4\n\n[[package]]\nname = \"coeur-arm\"\nversion = \"0.0.0\"\n"),
        ("lib.rs", "#![no_std]\nextern crate alloc;\n"),
    ] {
        fs::write(projet.join(nom), contenu).unwrap();
    }
    let options = [
        &format!("--remap-path-prefix={}/.rustup=/rustup", env::var("HOME").unwrap()),
        ARM[0],
        "-Crelocation-model=static",
        "-Cno-redzone=yes",
        // Les petits programmes sont liés avec lto=fat.
        "-Cembed-bitcode=yes",
    ]
    .join("\x1f");
    let sortie = Command::new(env::var_os("CARGO").unwrap())
        .args(["build", "--release", "--locked", "--message-format=json", "--target", target])
        .args(["-Zbuild-std=core,alloc,compiler_builtins", "-Zbuild-std-features=compiler-builtins-mem"])
        .arg("--manifest-path").arg(projet.join("Cargo.toml"))
        .env("CARGO_TARGET_DIR", out.join("coeur-arm-cible"))
        .env("CARGO_ENCODED_RUSTFLAGS", options)
        .stderr(std::process::Stdio::inherit())
        .output().expect("compilation de core pour les programmes ARM");
    assert!(sortie.status.success(), "compilation de core pour les programmes ARM");
    let racine = out.join("racine-arm");
    let _ = fs::remove_dir_all(&racine);
    let bibliotheques = racine.join("lib/rustlib").join(target).join("lib");
    fs::create_dir_all(&bibliotheques).unwrap();
    let messages = String::from_utf8(sortie.stdout).unwrap();
    // Cargo peut séparer les métadonnées (.rmeta) du code (.rlib) : garder les deux.
    let mut copiees = 0;
    for chemin in messages.split('"').filter(|c| !c.contains("libcoeur_arm")).map(Path::new) {
        let genre = chemin.extension().and_then(|e| e.to_str());
        if !matches!(genre, Some("rlib" | "rmeta")) { continue; }
        fs::copy(chemin, bibliotheques.join(chemin.file_name().unwrap())).unwrap();
        copiees += usize::from(genre == Some("rlib"));
    }
    assert_eq!(copiees, 3, "core, alloc et compiler_builtins attendus");
    racine
}

fn mot(octets: &[u8], position: usize, taille: usize) -> Option<u64> {
    let source = octets.get(position..position.checked_add(taille)?)?;
    let mut valeur = [0; 8];
    valeur[..taille].copy_from_slice(source);
    Some(u64::from_le_bytes(valeur))
}

/// `bti c`, `bti j`, `bti jc` ou `paciasp`.
fn pastille(instruction: u64) -> bool {
    matches!(instruction, 0xd503245f | 0xd503249f | 0xd50324df | 0xd503233f)
}

/// Contrôle un programme ARM fini, ELF ou image plate, y compris fourni de
/// l'extérieur : l'entrée porte une pastille et, dans un ELF, toute adresse de
/// code rangée dans les données ou formée par `adr`/`adrp+add` mène à une pastille.
pub fn programme_arm(octets: &[u8]) -> Result<(), String> {
    let absent = || "fichier tronqué".to_string();
    if octets.get(..4) != Some(b"\x7fELF") {
        return if mot(octets, 0, 4).is_some_and(pastille) { Ok(()) } else { Err("entrée sans pastille BTI".into()) };
    }
    if mot(octets, 18, 2) != Some(183) { return Err("ELF AArch64 attendu".into()); }
    let entree = mot(octets, 24, 8).ok_or_else(absent)?;
    let table = mot(octets, 32, 8).ok_or_else(absent)? as usize;
    let mut code = Vec::new();
    let mut donnees = Vec::new();
    for i in 0..mot(octets, 56, 2).ok_or_else(absent)? as usize {
        let p = table + i * 56;
        if mot(octets, p, 4) != Some(1) { continue; }
        let (debut, base, taille) = (
            mot(octets, p + 8, 8).ok_or_else(absent)? as usize,
            mot(octets, p + 16, 8).ok_or_else(absent)?,
            mot(octets, p + 32, 8).ok_or_else(absent)? as usize,
        );
        let contenu = debut.checked_add(taille).and_then(|fin| octets.get(debut..fin)).ok_or_else(absent)?;
        if mot(octets, p + 4, 4).unwrap() & 1 != 0 { code.push((base, contenu)); } else { donnees.push(contenu); }
    }
    // `None` hors du code ou pour une adresse non alignée, qui ne peut pas être
    // une instruction ; sinon, la présence d'une pastille.
    let cible = |adresse: u64| code.iter().find_map(|(base, texte)| {
        let position = adresse.checked_sub(*base)? as usize;
        (position < texte.len() && position % 4 == 0).then(|| mot(texte, position, 4).is_some_and(pastille))
    });
    if cible(entree) != Some(true) { return Err("entrée sans pastille BTI".into()); }
    let exiger = |adresse: u64, origine: &str| match cible(adresse) {
        Some(false) => Err(format!("cible {adresse:#x} sans pastille BTI ({origine})")),
        _ => Ok(()),
    };
    for contenu in donnees {
        for position in (0..contenu.len().saturating_sub(7)).step_by(8) {
            exiger(mot(contenu, position, 8).unwrap(), "pointeur")?;
        }
    }
    for (base, texte) in &code {
        let mut pages = [None; 32];
        for position in (0..texte.len().saturating_sub(3)).step_by(4) {
            let (i, pc) = (mot(texte, position, 4).unwrap(), base + position as u64);
            let destination = (i & 31) as usize;
            // Immédiat signé de 21 bits commun à adr et adrp.
            let relatif = (((i >> 5 & 0x7ffff) << 2 | i >> 29 & 3) << 43) as i64 >> 43;
            match i & 0x9f000000 {
                // `adr x, .` : base d'une table de sauts, jamais une destination.
                0x10000000 if relatif == 0 => {}
                0x10000000 => exiger(pc.wrapping_add(relatif as u64), "adr")?,
                0x90000000 => {
                    pages[destination] = Some((pc & !0xfff).wrapping_add((relatif << 12) as u64));
                    continue;
                }
                // add x, x, #imm12
                _ if i & 0xffc00000 == 0x91000000 => {
                    if let Some(page) = pages[(i >> 5 & 31) as usize] {
                        exiger(page + (i >> 10 & 0xfff), "adrp+add")?;
                    }
                }
                _ => {}
            }
            // Suivi linéaire : oublier un registre réécrit, et tous après b, bl, br, blr ou ret.
            pages[destination] = None;
            if matches!(i >> 26, 0x05 | 0x25) || i >> 25 == 0x6b {
                pages = [None; 32];
            }
        }
    }
    Ok(())
}

/// Refuse l'image si un programme ARM livré n'a pas ses pastilles.
pub fn exiger_arm(chemin: &Path) {
    if let Err(raison) = programme_arm(&fs::read(chemin).unwrap()) {
        panic!("programme ARM refusé, {} : {raison}", chemin.display());
    }
}

/// Objet C ou C++ x86_64 : une adresse absolue sur 32 bits (`-fPIE` oublié)
/// empêcherait de placer le programme à une base tirée au hasard.
pub fn objet_x86(octets: &[u8]) -> Result<(), String> {
    let absent = || "objet tronqué".to_string();
    if octets.get(..4) != Some(b"\x7fELF") || mot(octets, 18, 2) != Some(62) { return Err("objet x86_64 attendu".into()); }
    let table = mot(octets, 40, 8).ok_or_else(absent)? as usize;
    let nombre = mot(octets, 60, 2).ok_or_else(absent)? as usize;
    let section = |i: usize| table + i * 64;
    for s in (0..nombre).map(section) {
        if mot(octets, s + 4, 4).ok_or_else(absent)? != 4 { continue; } // SHT_RELA
        // Seules comptent les sections chargées : pas les tables de débogage.
        let visee = section(mot(octets, s + 44, 4).ok_or_else(absent)? as usize);
        if mot(octets, visee + 8, 8).ok_or_else(absent)? & 2 == 0 { continue; }
        let (debut, taille) = (mot(octets, s + 24, 8).ok_or_else(absent)? as usize, mot(octets, s + 32, 8).ok_or_else(absent)? as usize);
        for r in (debut..debut + taille).step_by(24) {
            // R_X86_64_32 et R_X86_64_32S.
            if matches!(mot(octets, r + 8, 4).ok_or_else(absent)?, 10 | 11) {
                return Err("adresse absolue sur 32 bits, -fPIE manquant".into());
            }
        }
    }
    Ok(())
}
