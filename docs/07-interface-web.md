# 07 : Interface web

Rendu serveur TSX + htmx (ADR-0004) + réactivité locale par composants **Alpine.js build CSP**
(ADR-0011). Objectif : chaque page <= ~250 lignes, composants partagés dans `src/web/components/`.
Apparence, composants, états et accessibilité : **`docs/12-systeme-de-design.md`** (normatif) ;
liste de contrôle avant livraison : `docs/12` §12.

## Pages

| Page | Contenu |
|---|---|
| `/login`, `/login/mfa`, `/password/reset` | + bouton OIDC |
| `/` Tableau de bord | compteurs par état, file de revue, CVE KEV publiés, santé des bases, derniers événements |
| `/repos/:repo` + `/repos/:repo/upload` | liste filtrable (canal, état, nom), upload avec progression SSE |
| `/packages/:id` | métadonnées, dépendances, scans, findings, décisions, canaux, historique d'audit |
| `/review` File de revue, `/vulns` Vulnérabilités | décision + justification + waiver ; vue par CVE (quels paquets) |
| `/promotions` | demandes en attente, approbation 4 yeux |
| `/admin/repos` | dépôts, canaux, archs, mode de signature, public/privé, identifiants clients (secret affiché une fois) |
| `/sources`, `/sources/:id/search` | sources amont, recherche FTS dans l'index, import avec résolution de dépendances (aperçu de la liste avant import) |
| `/repos/:repo/setup` | snippets apt (deb822 + auth.conf), dnf (.repo), apk ; variante Dockerfile ; URL = `public_url` du serveur de dépôt (cible principale), jamais l'URL de l'app |
| `/admin/users`, `/admin/groups`, `/admin/directory` | comptes (source locale/annuaire, dernière synchro, droits effectifs avec le groupe d'origine de chaque rôle), jetons ; **groupes locaux** (membres, rôles, marqueur « secours ») ; **groupes d'annuaire** : mapping groupe AD/OIDC -> rôle global ou par dépôt (recherche du groupe dans l'annuaire, aperçu des membres) ; état des connecteurs (dernier succès, âge du cache vs `max_staleness`, bouton « synchroniser ») ; bandeau « connexion de secours » (ADR-0010) ; changements `admin`/`maintainer` soumis aux 4 yeux |
| `/audit` | recherche, filtres, export JSONL/CSV, bouton « vérifier la chaîne » |
| `/stats` | téléchargements par jour/dépôt/paquet |
| `/admin/health` | clamd, grype, âge des bases, clés (expiration), disque, jobs, **cibles de publication** (génération active par canal, retard, dernière vérification HTTP, dérive, bouton « resynchroniser ») |
| `/admin/settings` | politique (éditeur YAML validé + aperçu « que se passerait-il sur le catalogue actuel »), rétention, planifications, notifications, clés |
| `/me` | profil, MFA, sessions actives, jetons personnels |
| `/jobs/:id` | progression SSE d'un job (import, miroir, publication) |

## Règles

- Mise en page : `Layout` avec navigation selon les permissions (on n'affiche pas ce qu'on ne
  peut pas faire ; le serveur vérifie de toute façon).
- Formulaires : POST classiques améliorés par htmx (`hx-post`, `hx-target`) ; fonctionnent aussi
  sans JS. Champ caché `_csrf` + en-tête `X-CSRF-Token`. Validation à la sortie du champ par
  `formValidation` (confort), le serveur reste juge ; erreurs selon `docs/12` §6.
- Tables : pagination serveur (curseur), tri et filtres en query string (URL partageable).
- Confirmation des actions destructrices : fragment de confirmation serveur chargé par htmx dans un
  `<dialog>` piloté par `confirmDialog` (page de confirmation sans JS ; pas de `confirm()`), qui
  rappelle la cible exacte ; saisie du nom pour les actions irréversibles.
- Messages flash via cookie signé de courte durée.
- Accessibilité : WCAG 2.2 AA (`docs/12`), vérifiée par axe en Playwright sur chaque page.
- Langue : français (chaînes dans `src/web/i18n/fr.ts`, structure prête pour `en`).
- Liens, actions de formulaire et redirections : type `InternalPath` (`src/domain/internal-path.ts`), obtenu
  par `internalPath()` pour un chemin composé par l'application, par `parseInternalPath()` pour une valeur
  reçue (`next`, `HX-Redirect`). Une URL d'une autre origine, `javascript:` ou un segment `.` ou `..` est refusé.
- Globales du navigateur (`document`, `location`, `name`...) : permises dans `src/web/client/` seulement
  (`biome.browser-globals.json`).
- Aucun contenu de paquet (description, changelog, scripts) n'est rendu autrement qu'en texte
  échappé, dans des `<pre>` pour les scripts, tronqué au-delà de 64 KiB.

## Composants de base

`Layout`, `Nav`, `Table` (tri/pagination), `Pager`, `Badge` (état/sévérité), `FindingList`,
`DecisionForm`, `ConfirmDialog` (fragment), `Flash`, `JobProgress` (SSE via extension htmx sse
vendorisée), `CodeBlock` (snippets copiables), `SecretOnce`, `Time`, `EmptyState`, `Skeleton`,
`SeverityBadge`, `StateBadge`, `IconButton`, `Button`, `Icon`, `Field`, `Form`, `ErrorSummary`,
`CopyAction`, `ThemeToggle`, `VisibleText`. Spécification de chacun : `docs/12` §6. Restent à écrire avec les pages qui
s'en servent : `FindingList`, `DecisionForm`, `JobProgress`, `Tabs`, `Menu`.

Le HTML sort par `renderDocument` (page) ou `renderFragment` (échange htmx) de `src/web/render.ts`.
`Nav` reçoit les permissions du compte en propriété et ne montre que les entrées utiles.

## Réactivité locale (Alpine.js build CSP, ADR-0011)

Répartition : **htmx** pour tout ce qui lit ou modifie l'état serveur (fragments, pagination, SSE) ;
**Alpine** pour l'état d'affichage local, instantané et éphémère. Aucun appel réseau depuis Alpine.

| Composant (`src/web/client/components/`) | Où | Comportement |
|---|---|---|
| `navDisclosure` | `Layout` < 1024 px | ouvre/ferme la navigation, `aria-expanded`, `Échap` |
| `menu` | actions de ligne, compte | menu déroulant clavier (flèches, `Échap`, clic extérieur) |
| `tabs` | détail paquet, réglages | motif ARIA tabs, onglet reflété dans l'URL (`history.replaceState`) |
| `listFilter` | listes déjà rendues (canaux, archs, CVE d'un paquet) | filtre instantané côté client avec compteur annoncé ; les grandes listes restent filtrées côté serveur (query string) |
| `bulkSelect` | file de revue, promotions | sélection multiple, barre d'actions groupées, compteur |
| `formValidation` | tous les formulaires | validation à la sortie du champ, récapitulatif d'erreurs focalisé |
| `confirmDialog` | actions destructrices | `<dialog>` modal, focus piégé et restitué, saisie de confirmation |
| `copyButton` | `CodeBlock`, empreintes, `requestId` | copie dans le presse-papiers, retour « Copié » annoncé |
| `themeToggle` | `/me`, en-tête | clair/sombre/système (cookie `lockmaster_theme`, non sensible) |
| `flashQueue` | `Layout` | file de notifications, pause au survol/focus, erreurs persistantes |
| `relativeTime` | `Time` | met à jour « il y a 3 min » sans requête |

`SecretOnce` n'a pas de composant Alpine : la case « J'ai enregistré ce secret » est un champ `required`,
donc exigée par le navigateur même sans JavaScript. Écrits à ce jour : `navDisclosure`, `formValidation`,
`confirmDialog`, `copyButton`, `themeToggle`, `flashQueue` ; les autres viennent avec leur page.

Chaque composant est une fabrique typée testée en unitaire (vitest, happy-dom si besoin) **avant**
d'être écrite (TDD), puis couverte par un parcours Playwright quand elle intervient dans un flux
critique. Le TSX ne référence que des noms (`x-data="bulkSelect"`, `x-on:click="toggleAll"`) ; la
liste des noms valides est un type (`AlpineComponentName`, `src/web/contracts/alpine.types.ts`) : un
`x-data` inconnu ne compile pas.

## Fichiers du navigateur

| Fichier servi | Origine |
|---|---|
| `static/app.css`, `static/fonts/` | écrits à la main, polices du kit |
| `static/app.js` | `src/web/client/main.ts` (Alpine build CSP et nos composants) compilé par esbuild, ignoré par git. `pnpm build` le produit dans `dist/static/`, sans carte de source. `pnpm dev` le produit au démarrage avec sa carte ; après une modification de `src/web/client/`, relancer `node scripts/build-client.mjs` |
| `static/vendor/htmx.min.js` | copie non modifiée du paquet de développement `htmx.org` par `node scripts/vendor-htmx.mjs`, avec sa licence ; un test la compare au paquet |

Les licences de htmx et de Phosphor, copiés dans le livrable sans être des dépendances de production, sont
ajoutées à `THIRD-PARTY-LICENSES.txt` par `scripts/build.mjs`. Le paquet `@alpinejs/csp` déclare la licence MIT
sans en livrer le texte : `src/web/client/LICENSE-alpine.txt` le fournit.

**htmx et l'évaluation de code.** `app.js` ne contient ni `eval` ni `new Function`. htmx 2 en contient : les
filtres entre crochets de `hx-trigger`, `hx-on`, `hx-vars` et les valeurs `js:` de `hx-vals` et `hx-headers`
évaluent une chaîne. Tous passent par le réglage `allowEval`, que `Layout` met à `false` dans la balise
`<meta name="htmx-config">` (`src/web/htmx-config.ts`) : aucune chaîne n'est évaluée, et la CSP sans
`unsafe-eval` l'interdirait de toute façon. `hx-on`, `hx-vars` et `js:` restent alors sans effet. Un filtre
`hx-trigger="click[...]"`, lui, n'est pas ignoré : htmx le remplace par « toujours vrai », et la requête part
à chaque événement. Ne jamais écrire de filtre ; un test refuse cette syntaxe dans `src/web`.
Le fichier vendorisé n'est pas modifié. Contrôles : `test/security/SEC-12-*`, dont l'exécution du vrai
`app.js` sous un drapeau de V8 qui refuse toute évaluation de chaîne.
