# Sorties de Grype

Les fichiers `grype-*.json` viennent de vraies exécutions de Grype 0.120.1 (binaire épinglé, `packaging/versions.env`)
avec la base officielle construite le 2026-12-30T06:20:26Z (schéma v6.1.11), relevées le 2026-12-31 :
`grype sbom:<fichier> -o json --by-cve` et, pour `grype-db-status.json`, `grype db status -o json`.

Elles sont réduites : seules quelques correspondances sont gardées ; descriptions, liens, CWE, configuration,
fournisseurs et horodatage sont retirés ; les chemins locaux sont remplacés. Les autres valeurs sont intactes.

| Fichier                | Paquet analysé                                                                              |
| ---------------------- | ------------------------------------------------------------------------------------------- |
| `grype-deb.json`       | `libssl3` 3.0.9-1, source `openssl`, debian-12                                              |
| `grype-rpm.json`       | `openssl-libs` 1:3.0.1-43.el9_0, source `openssl`, rocky-9                                  |
| `grype-apk.json`       | `libcrypto3` 3.3.0-r1, source `openssl`, alpine-3.20                                        |
| `grype-empty.json`     | paquet inconnu de la base, debian-12 : aucune correspondance                                |
| `grype-no-distro.json` | purl sans `distro` : code de retour 0, aucune correspondance, distribution vide             |
| `grype-eol-rpm.json`   | `openssl` 1:1.0.2k-1, amzn-2 : alerte `distro-eol` avec une correspondance sans CVE         |
| `grype-eol-empty.json` | paquet inconnu, debian-9 : alerte `distro-eol` sans correspondance                          |
| `grype-ignored.json`   | `linux-libc-dev` 6.1.1-1, debian-12, options par défaut : 13 365 exclusions, une gardée ici |

`fake-grype.mjs` est un faux binaire scripté par les tests, pas une sortie réelle.
