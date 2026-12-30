# ADR-0019 : `src/` regroupé en `modules/` et `infra/`

- Statut : accepté (décision du porteur, 2026-12-30)
- Date : 2026-12-30

## Contexte

`src/` comptait 21 dossiers au même niveau : fonctionnalités (`audit`, `publish`...), moyens techniques
(`db`, `storage`...) et points d'entrée (`cli`, `http`, `signer`) s'y mélangeaient. M4 à M8 en ajoutent
(`net`, `upstream`, `stats`, `notify`).

Plusieurs contrôles reposent sur des chemins : règles de couches, motifs interdits, seuils de couverture,
relecture obligatoire. Un contrôle qui vise un chemin disparu reste au vert sans rien vérifier.

## Décision

1. À la racine de `src/` : les entrées et la présentation (`main.ts`, `app.ts`, `cli/`, `http/`, `web/`,
   `signer/`), le socle partagé (`config/`, `domain/`, `formats/`) et les déclarations globales (`types/`).
2. `modules/` : ce que fait l'application (`audit`, `auth`, `pipeline`, `publish`, `repos`, `scan`, puis
   `upstream`, `stats`, `notify`).
3. `infra/` : les moyens techniques sans règle métier (`crypto`, `db`, `jobs`, `process`,
   `signer-client`, `storage`, `system`, `log.ts`, puis `net`).
4. `infra` n'importe jamais `modules` ni une entrée ; `modules` n'importe jamais `cli`, `http` ni `web`.
   Deux règles de `dependency-cruiser` l'imposent.
5. Les alias (`#audit/*`, `#db/*`...) et l'arborescence de `test/` gardent leur nom court, sans niveau
   `modules/` ni `infra/`. La documentation peut citer un module par ce nom court.
6. `test/integration/guard-paths.test.ts` échoue si un contrôle cite un chemin de `src/` qui n'existe pas.

## Justification

Les emplacements viennent des imports constatés, pas des noms :
- `formats` et `domain` restent à la racine : `storage` et `signer` importent `formats`, et 16 dossiers
  importent `domain/errors.ts`. Dans `modules/`, ils feraient dépendre `infra` de `modules`.
- `http` reste à la racine : il importe `auth`, `pipeline` et `publish`.
- Grâce aux alias, les imports entre modules ne changent pas.

## Alternatives écartées

- Accès à la base répartis dans chaque module : les dépôts sont lus par cinq modules, et une décision relit
  comptes et jetons dans sa transaction. `db/repos` reste groupé ; à réexaminer après M4.
- Vues et composants Alpine dans les modules : les interdits de l'interface (`x-html`, `hx-on`, `style=`)
  sont contrôlés sous `src/web/`.
- Statu quo : lisible à dix dossiers, plus à vingt-cinq.

## Conséquences

- Aucun changement de comportement ni de livrable : mêmes bundles, mêmes noms dans `dist/`.
- Règles de couches renforcées : `domain` et `formats` n'importent plus aucun module d'`infra`, et le
  signataire aucun module de `modules/` (`audit` et `repos` n'étaient pas cités auparavant).
- Les ADR antérieurs et les migrations SQL (vérifiées par leur sha256) gardent les anciens chemins.
- Documents mis à jour : `CONVENTIONS.md`, `docs/01` et les chemins cités dans les autres documents.
