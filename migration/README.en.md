# NovaKernel · Source extraction 04A · 8 December 2026

[Français](README.md) · [Replay](replay.md) · [Checksums](SHA256SUMS)

**Recommendation for review** — accept source extraction and equivalence for the two ordinary builds. The complete kernel still needs the pinned system assembly. The historical 5U script fails its formatting check in both trees. No production integration, source removal, guest boot or physical run took place.

## Ownership and dependencies

The [lock](source.lock.json) pins NovaOS `f1b0373a5811287064add8238c3b1483e42e60bd`, Kernel projection `67872ae0c6697a20c015f500b5dd838fb9d63550`, tree `ecf99cd50335dad6584640056541587f05f895fa`, the three components and Cargo locks. The [inventory](inventory.json) gives paths, modes, objects, lengths, SHA-256 and roles. Delivery commits add tooling and evidence outside the projection.

| Proposed owner | Contents and dependencies |
|---|---|
| NovaKernel | All 236 files in `novaOS/kernel/`, including both HAL and assembly targets, memory, IRQs, exceptions, SMP, scheduling, processes, IPC, capability enforcement, hardware mediation, linking and construction. Contents and modes unchanged. |
| NovaKernel, VT-d | The 15 files under `boot/diagnostic-5u/` and only `boot/diagnostic-5e/topologie5i.rs` bring the total to 252. The separate 5U workspace has no external Cargo dependency. Keep its lock, tests, README and recipe together. The final ABI step requires the system. |
| NovaSDK | Its existing lock restores 123 entries including ABI contracts, generators and clients at their relative paths. No duplicate selector definitions. |
| NovaOS | System workspace, panic profile, root lock, Cargo configuration, toolchain selection, Make, assembly, other diagnostics, system recipes, services and user drivers. NovaCoreUtils supplies migrated commands and NovaFS the engine at unchanged pins. Experimental CUT stays outside the ordinary profile. |

Within `novaOS/`, `kernel/build.rs` still has mixed responsibilities. It reads instance and installation contracts, invokes user builds and generates the embedded catalogue before linking. Services, Ring 3 programs, compilation tools and client interfaces retain their current owners. Pinned inputs and contracts feed user objects, which feed the kernel. No upstream source provider requires the final kernel to supply its files. The external assembler sits above this graph. Moving the constructor independently could introduce cycles or change profiles.

The [dependency register](evidence/dependencies.json) separates observed depfile paths, external Rust literals and recipe references. Watching a directory does not prove individual reads. The 43 external literal occurrences include 12 SDK and 31 NovaOS paths, including boot, protocol and conditional modules. Dynamic paths may require additional analysis.

The x86_64 kernel links 5U. Consumers include `hardware/physical_dma`, `admission_a8` and `memory/mmio_passif` depending on profile, plus diagnostic 5W. The shared 5I module serves 5E (entry, phase and passive test), the 5I reader, 5U, 5W (entry, Ethernet and PCI test) and the `vtd_collectes` bench. A8 preparation also reads 5U files directly. Restore one authoritative copy at its historical path. No new public API.

Nine companion entries retain MIT, notices and attributes. The root licence reproduces the original MIT terms. Keep the Spleen BSD attribution. The overlay leaves integrator and SDK notices in place. All 30 third-party archives in the system Cargo lock were checked by digest. The register records declared licences, including optional packages. Third-party crates are not vendored here. Review obligations for the actual linked set before binary distribution.

## History and recovery

The [mapping](history.json) covers all 628 ancestors including the tip. Before reorganisation `3294ebf48849de02b97e57b6990205ed66b891dd`, the projection restores the novaOS prefix. Historical files in those subtrees are included. The 213 projected commits preserve authors, committers, dates, applicable encoding and messages. The 415 unchanged states map to their projected ancestor. Redundant parents are reduced by ancestry. Original signatures, if present, remain verifiable only in NovaOS. Trees, parents and metadata were checked. A second extraction reproduced the tip and byte-identical map.

Recovery on a separate volume reused earlier backups with an encrypted increment of 177 objects. Strict Git checks passed for 120 durable references, ten worktree states, 1,116 commits including 86 private and 27,469 expected objects. Ephemeral session refs are excluded. Outside the source ancestry, 33 commits touch the searched paths, including one private commit. Recovery references remain private. Suspended histories were not published separately. The private procedure restores to a fresh destination and checks digests, sets and indexes. The key stays on the Mac. Public counts attest the check and cannot restore private data by themselves.

## Differential qualification

| Check | AArch64 | x86_64 |
|---|---:|---:|
| Depfile entries, including Kernel | 173 incl. 104 | 192 incl. 120 |
| Ordinary product paths compared byte for byte | 55/55 | 57/57 |
| Of those, prior 03C products plus workspace library | 42 + 1 | 42 + 1 |
| Separate 5U host tests | 45/45 native | 45/45 Rosetta |
| Target C layouts | 16 | 16 |

[Products and inputs](evidence/comparison.json) include both checked ELF kernels and dependency libraries. Multiple paths may identify the same product. All 84 historical controls and two workspace libraries also match 03C. Fresh builds at one path isolated the source substitution. The final build was repeated after extending checks to 8,055 inputs. Nine ABI tests, five documentation tests, 48 selectors and [layouts](evidence/layouts.json) passed. See the [registry](evidence/registry.txt), [measurements](evidence/qualification.json), [Kernel receipt](evidence/receipt.json) and [system receipt](evidence/system.json).

The [19 cases](evidence/gates.json) include three acceptances and sixteen refusals before Make. They cover a missing blob despite its historical NovaOS copy, a false blob, wrong repository, links, modes, extra paths and receipts. These checks assume trusted tools and host, exclusive private directories and preinstalled caches. A compromised host is outside that model. Invoking raw Make or Cargo skips the new Kernel gate.

**Historical 5U exception accepted by engineering.** The full recipe exits 1 in both trees. The 25 rustfmt differences in lib.rs and tests.rs produce the same normalised diagnostic. Sources remain unchanged. Subsequent checks ran separately. Both Darwin executables and all three no_std libraries, including x86_64 UEFI, match at constant paths. [Product digests and named tests](evidence/five.json).

Only the ordinary profile was compared. All 67 feature declarations are unchanged. Experimental combinations, power failures, boot and physical behaviour were not requalified. Identical comparable inputs and products did not warrant new guest runs. Paths and tool versions still affect hashes. Registry checks use Apple Clang 21 because of the existing Homebrew libc++ header discrepancy. Two older SDK 0.2.0 ELFs remain unreproduced. The freeze on 33bfa7c6 remains in effect and physical A8 stays closed.

## Proposed follow-up subject to review

After separate approval, add a fourth NovaOS lock pinning the exact delivery, projection, trees and inventory. Import only the 252 owned entries from Git before compilation and publish the receipt last. Keep shared 5I and 5U paths for every reader, check affected profiles and handle removal separately. Avoid coupling the future integrator to this evidence tool pinned to its own earlier revision. Roll back today by using the historical assembly at the recorded base. NovaOS needs no reverse change.
