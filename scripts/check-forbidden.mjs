#!/usr/bin/env node
// Contrôle CI des motifs interdits (CONVENTIONS.md §Invariants, §Style d'écriture ; docs/09 M0), appliqué
// à tout le dépôt. Les répertoires cachés (configuration locale d'outils) sont ignorés, sauf .github.
// Usage : node scripts/check-forbidden.mjs [racine]
import { lstatSync, readdirSync, readFileSync } from 'node:fs';
import { join, relative, resolve, sep } from 'node:path';
import { aiTypoFindings } from './lib/typography.mjs';

const root = resolve(process.argv[2] ?? join(import.meta.dirname, '..'));

const SKIPPED_DIRS = new Set(['node_modules', 'dist', 'out', 'coverage']);
const SCANNED_HIDDEN_DIRS = new Set(['.github']);
const TEXT_FILE =
  /\.(md|ts|tsx|mts|cts|js|mjs|cjs|json|toml|ya?ml|sql|css|sh|conf|service|socket|container|network|volume|txt|html|tsv|csv)$|(^|\/)(Containerfile|Dockerfile|CODEOWNERS)$/;
const VENDORED = /^(src\/web\/static\/(fonts|vendor)\/|test\/fixtures\/(corpus|upstream)\/)|(^|\/)LICENSE[^/]*$/;

const SRC_RULES = [
  [
    /\b(child_process|childProcess|cp)\.exec(Sync)?\s*\(|(^|[^.\w$])exec(Sync)?\s*\(/m,
    'child_process.exec interdit (invariant 3)',
  ],
  [/\bshell\s*:\s*true\b/, 'shell: true interdit (invariant 3)'],
  [/\beval\s*\(/, 'eval interdit (invariant 3)'],
  [/\bnew\s+Function\s*\(/, 'new Function interdit (invariant 3)'],
  [/from\s+['"]node:vm['"]|from\s+['"]vm['"]|require\(\s*['"](node:)?vm['"]\s*\)/, 'node:vm interdit (invariant 3)'],
  [/dangerouslySetInnerHTML/, 'dangerouslySetInnerHTML interdit (invariant 10)'],
  [
    /NODE_TLS_REJECT_UNAUTHORIZED|rejectUnauthorized\s*:\s*false/,
    'désactivation de la vérification TLS interdite (invariant 8)',
  ],
];
const WEB_RULES = [
  [/\bx-html\b/, 'x-html interdit (ADR-0011)'],
  [/\shx-on(:|-|=)/, 'hx-on interdit (ADR-0011)'],
  [/\sstyle=/, 'attribut style= interdit (CSP)'],
  [
    /from\s+['"]alpinejs['"]|import\s+['"]alpinejs['"]|require\(\s*['"]alpinejs['"]\s*\)/,
    "import 'alpinejs' interdit : build CSP (ADR-0011)",
  ],
];

// Un remplacement SQL (INSERT OR REPLACE, REPLACE INTO, `orReplace()` de Kysely) supprime puis insère :
// il contournerait les triggers d'ajout seul (audit, décisions). Les commentaires peuvent en parler.
const REPLACE = /\bOR\s+REPLACE\b|\bREPLACE\s+INTO\b|\.orReplace\s*\(|\.replaceInto\s*\(/i;
// `Tx` n'est qu'un marquage de type : seul src/db/tx.ts en fabrique un (invariant 9 tenu par le compilateur).
const TX_CAST = /\bas\s+Tx\b/;

/** Texte sans commentaires : `--` en SQL, lignes de commentaire (`//`, `/*`, `*`) ailleurs. */
function withoutComments(text, sql) {
  if (sql) return text.replace(/--[^\n]*/g, '');
  return text
    .split('\n')
    .filter((line) => !/^\s*(\/\/|\/\*|\*)/.test(line))
    .join('\n');
}

function* walk(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      const hidden = entry.name.startsWith('.') && !SCANNED_HIDDEN_DIRS.has(entry.name);
      if (!hidden && !SKIPPED_DIRS.has(entry.name)) yield* walk(full);
    } else if (entry.isFile() && lstatSync(full).isFile()) {
      yield relative(root, full).split(sep).join('/');
    }
  }
}

const findings = [];
for (const rel of walk(root)) {
  if (VENDORED.test(rel) || rel.startsWith('node_modules/')) continue;
  const isSource = /^src\/.*\.(ts|tsx|mts)$/.test(rel);
  if (!TEXT_FILE.test(rel) && !isSource) continue;
  const text = readFileSync(join(root, rel), 'utf8');
  for (const finding of aiTypoFindings(text)) findings.push(`${rel} : caractère interdit ${finding}`);
  const isSql = /^src\/.*\.sql$/.test(rel);
  if ((isSource || isSql) && REPLACE.test(withoutComments(text, isSql))) {
    findings.push(`${rel} : OR REPLACE / REPLACE INTO interdit, contourne les triggers d'ajout seul (invariant 9)`);
  }
  if (!isSource) continue;
  if (rel !== 'src/db/tx.ts' && TX_CAST.test(withoutComments(text, false))) {
    findings.push(`${rel} : as Tx réservé à src/db/tx.ts (invariant 9)`);
  }
  const rules = rel.startsWith('src/web/') ? [...SRC_RULES, ...WEB_RULES] : SRC_RULES;
  // Un gestionnaire 404 supplémentaire échapperait au contrôle d'accès (src/http/authorize.ts).
  if (rel !== 'src/http/errors.ts' && /\bsetNotFoundHandler\s*\(/.test(text)) {
    findings.push(`${rel} : setNotFoundHandler réservé à src/http/errors.ts (invariant 7)`);
  }
  // Remplacer la synchronisation de dossier des blobs supprimerait leur durabilité sans bruit (piège A9) :
  // l'option n'est utilisée que par les tests.
  if (rel !== 'src/storage/fs-blobs.ts' && /\bsyncDirectory\b/.test(text)) {
    findings.push(`${rel} : syncDirectory réservé à src/storage/fs-blobs.ts et aux tests (piège A9)`);
  }
  for (const [pattern, message] of rules) {
    if (pattern.test(text)) findings.push(`${rel} : ${message}`);
  }
}

if (findings.length > 0) {
  process.stderr.write(`Motifs interdits (CONVENTIONS.md) :\n- ${findings.join('\n- ')}\n`);
  process.exit(1);
}
