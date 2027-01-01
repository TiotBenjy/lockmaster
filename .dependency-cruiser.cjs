// Règles de couches de lockmaster (docs/01 §6). Exécuté par `pnpm check` et en CI.
// Une règle ajoutée ici se teste dans test/integration/dependency-rules.test.ts.

// Un module cité ici existe, ou figure parmi les emplacements prévus de test/integration/guard-paths.test.ts.
const MODULES = '^src/modules/';
const INFRA = '^src/infra/';
const ENTRIES = ['^src/(cli|http|web|signer)/', '^src/(app|main)\\.ts$'];
const SIGNER_FORBIDDEN = [MODULES, '^src/(cli|http|web)/', '^src/infra/(db|jobs|net|signer-client|storage)/'];
const NODE_IO = '^(node:)?(fs|fs/promises|net|child_process|http|https|http2|dgram|tls|dns|worker_threads)$';

/** @type {import('dependency-cruiser').IConfiguration} */
module.exports = {
  forbidden: [
    {
      name: 'not-to-unresolvable',
      comment:
        "Un import non résolu échappe à toutes les autres règles (alias compris) : c'est une erreur, pas un oubli silencieux.",
      severity: 'error',
      from: {},
      to: { couldNotResolve: true },
    },
    {
      name: 'no-circular',
      severity: 'error',
      comment: 'Aucun cycle de dépendances (docs/01 §6).',
      from: {},
      to: { circular: true },
    },
    {
      name: 'pure-core-no-io-module',
      severity: 'error',
      comment: "domain/ et formats/ restent purs : ni infra/, ni modules/, ni point d'entrée (docs/01 §6).",
      from: { path: '^src/(domain|formats)/' },
      to: { path: [INFRA, MODULES, ...ENTRIES] },
    },
    {
      name: 'infra-no-module',
      severity: 'error',
      comment: "infra/ ne connaît ni les fonctionnalités ni les points d'entrée (ADR-0019).",
      from: { path: INFRA },
      to: { path: [MODULES, ...ENTRIES] },
    },
    {
      name: 'modules-no-entry',
      severity: 'error',
      comment: "Les points d'entrée assemblent les modules, jamais l'inverse (ADR-0019).",
      from: { path: MODULES },
      to: { path: ENTRIES },
    },
    {
      name: 'pure-core-no-node-io',
      severity: 'error',
      comment: "domain/ et formats/ n'utilisent aucune API d'I/O de Node (docs/01 §6).",
      from: { path: '^src/(domain|formats)/' },
      to: { dependencyTypes: ['core'], path: NODE_IO },
    },
    {
      name: 'http-web-no-db',
      severity: 'error',
      comment: 'Les routes et pages appellent des services, jamais la base (CONVENTIONS.md).',
      from: { path: '^src/(http|web)/' },
      to: { path: '^src/infra/db/' },
    },
    {
      name: 'only-signer-imports-signer',
      severity: 'error',
      comment:
        "ADR-0009 : l'application passe par src/infra/signer-client/, jamais par src/signer/ (point d'entrée et bundle distincts).",
      from: { path: '^src/', pathNot: '^src/signer/' },
      to: { path: '^src/signer/' },
    },
    {
      name: 'signer-isolated',
      severity: 'error',
      comment: "ADR-0009 : le signataire n'a ni réseau, ni HTTP, ni accès à la base de l'application.",
      from: { path: '^src/signer/' },
      to: { path: SIGNER_FORBIDDEN },
    },
    {
      name: 'signer-isolated-transitive',
      severity: 'error',
      comment: 'ADR-0009 : même règle à travers les modules partagés (config, log...) que le signataire importe.',
      from: { path: '^src/signer/' },
      to: { path: SIGNER_FORBIDDEN, reachable: true },
    },
    {
      name: 'signer-no-network-api',
      severity: 'error',
      comment: 'ADR-0009 : aucune API réseau dans le signataire (socket Unix par node:net seulement).',
      from: { path: '^src/signer/' },
      to: { dependencyTypes: ['core'], path: '^(node:)?(http|https|http2|dgram|tls|dns)$' },
    },
    {
      name: 'web-client-isolated',
      severity: 'error',
      comment:
        "ADR-0011 : le code navigateur n'importe aucun module serveur, même pour un type ; les types partagés sont dans src/web/contracts/.",
      from: { path: '^src/web/client/' },
      to: { path: '^src/', pathNot: ['^src/web/client/', '^src/web/contracts/'] },
    },
    {
      name: 'web-client-contracts-type-only',
      severity: 'error',
      comment: "Le code navigateur n'importe un contrat que par `import type`, effacé à la compilation.",
      from: { path: '^src/web/client/' },
      to: { path: '^src/web/contracts/', dependencyTypesNot: ['type-only'] },
    },
    {
      name: 'web-contracts-isolated',
      severity: 'error',
      comment:
        "Un contrat décrit ce qui part au navigateur : il ne reprend aucun type interne du serveur, de Node ou d'un paquet.",
      from: { path: '^src/web/contracts/' },
      to: { pathNot: '^src/web/contracts/' },
    },
    {
      name: 'web-client-no-node',
      severity: 'error',
      comment: "ADR-0011 : le code navigateur n'utilise aucun module de Node.",
      from: { path: '^src/web/client/' },
      to: { dependencyTypes: ['core'] },
    },
    {
      name: 'sandbox-no-secrets',
      severity: 'error',
      comment: "Le code qui analyse les paquets non fiables n'accède ni à la base, ni aux secrets, ni au réseau.",
      from: { path: '^src/modules/pipeline/sandbox/' },
      to: { path: ['^src/infra/(crypto|db|net|signer-client)/', '^src/(config|signer)/'] },
    },
    {
      name: 'rpm-worker-inspection-only-pool',
      severity: 'error',
      comment:
        "Mode resign : seul le pool d'analyse, qui a validé le message du worker, refait une inspection RPM (docs/03 §3.4).",
      from: { path: '^src/', pathNot: '^src/modules/pipeline/sandbox/pool\\.ts$' },
      to: { path: '^src/formats/rpm/inspected-rpm-from-worker\\.ts$' },
    },
    {
      name: 'rpm-inspection-registry-private',
      severity: 'error',
      comment: 'Mode resign : hors de formats/rpm/, une inspection RPM ne se fabrique pas (docs/03 §3.4).',
      from: { path: '^src/', pathNot: '^src/formats/rpm/' },
      to: { path: '^src/formats/rpm/inspected-rpm\\.ts$' },
    },
    {
      name: 'targets-independent',
      severity: 'error',
      comment: 'Les cibles de publication sont indépendantes les unes des autres.',
      from: { path: '^src/modules/publish/targets/([^/]+)\\.ts$' },
      to: {
        path: '^src/modules/publish/targets/',
        pathNot: ['^src/modules/publish/targets/$1\\.ts$', '^src/modules/publish/targets/types\\.ts$'],
      },
    },
    {
      name: 'src-not-from-tests',
      severity: 'error',
      comment: "Le code livré n'importe jamais le code de test.",
      from: { path: '^src/' },
      to: { path: '^test/' },
    },
  ],
  options: {
    doNotFollow: { path: 'node_modules' },
    exclude: { path: '^(node_modules|dist|out|coverage)/' },
    tsPreCompilationDeps: true,
    tsConfig: { fileName: 'tsconfig.json' },
    enhancedResolveOptions: {
      exportsFields: ['exports'],
      conditionNames: ['import', 'require', 'node', 'default', 'types'],
      extensions: ['.ts', '.tsx', '.js', '.mjs', '.cjs'],
    },
  },
};
