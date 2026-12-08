# NovaKernel

[Rapport français](migration/README.md) · [English report](migration/README.en.md) · [Reproduction / Replay](migration/replay.md)

**Lot 04A · extraction de sources.** Le [noyau](novaOS/kernel/Cargo.toml) x86_64 et AArch64 se construit dans l’assemblage système verrouillé. La [bibliothèque VT-d 5U](novaOS/boot/diagnostic-5u/Cargo.toml) se construit aussi séparément avec [topologie5i.rs](novaOS/boot/diagnostic-5e/topologie5i.rs). Les chemins et le constructeur d’origine restent intacts. NovaOS conserve ses sources et son autorité jusqu’à décision de raccordement.

**Source extraction.** Building the complete kernel still requires the pinned system assembly. Only the 5U library and its shared topology module build separately. NovaOS remains authoritative pending integration review. See the [source lock](migration/source.lock.json), [history map](migration/history.json), [MIT licence](LICENSE) and [third-party notices](novaOS/licenses/).

Le README historique 5U garde ses chemins d’origine. Ses trois renvois externes sont accessibles dans le [dossier d’origine](https://github.com/NaviStorm/NovaOS/blob/f1b0373a5811287064add8238c3b1483e42e60bd/novaOS/boot/diagnostic-5u/README.md).
