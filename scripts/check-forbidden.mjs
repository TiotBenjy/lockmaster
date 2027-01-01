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

// Un remplacement SQL (INSERT OR REPLACE, REPLACE INTO, contrainte ON CONFLICT REPLACE, `orReplace()` de
// Kysely) supprime puis insère : il contournerait les triggers d'ajout seul (audit, décisions). Un
// commentaire sur sa propre ligne peut en parler (voir `codeToCheck`).
const REPLACE = /\bOR\s+REPLACE\b|\bREPLACE\s+INTO\b|\bON\s+CONFLICT\s+REPLACE\b|\.orReplace\s*\(|\.replaceInto\s*\(/i;
// `Tx` n'est qu'un marquage de type : seul src/infra/db/tx.ts en fabrique un (invariant 9 tenu par le compilateur).
// Formes refusées ailleurs : `as Tx` (ou `as espace.Tx`, `as (Tx)`), conversion `<Tx>valeur`,
// `import('...').Tx`, alias d'import ou d'export (`Tx as T`), alias de type (`type T = Tx`) et type qui
// étend Tx (`extends Tx`, aucun usage dans src/), qui permettraient ensuite `as T`.
// Garde heuristique, pas un analyseur : une conversion indirecte (`as never`, `as any`, `as Parameters<...>[0]`)
// lui échappe ; `as never` n'est pas interdit partout (usages légitimes), la revue reste nécessaire.
const TX_FORGERIES = [
  /\bas\s+(?:[\w$]+\s*\.\s*)*Tx\b/,
  /\bas\s*\(\s*Tx\s*\)/,
  /\bextends\s+Tx\b/,
  /(?<![\w$])<\s*Tx\s*>/,
  /\)\s*\.\s*Tx\b/,
  /\bTx\s+as\s+[\w$]+/,
  /\btype\s+[\w$]+(?:\s*<[^>]*>)?\s*=\s*Tx\b/,
];

/** Fichiers de `serve` qui transmettent les analyseurs de test de startServer jusqu'au pipeline. */
const SERVE_FILES =
  /^src\/cli\/commands\/(serve|serve-services|serve-services\.types|serve-scanners|serve-scanners\.types)\.ts$/;
const SERVE_OPTION_USES = [
  [/\bServeServiceOptions\b/, 'ServeServiceOptions'],
  [/\boptions\s*\.\s*scanners\b/, 'options.scanners'],
  [/\bcreateServeServices\s*\(/, 'createServeServices'],
  [/\bcreateServeScanners\s*\(/, 'createServeScanners'],
];

// Texte dont les commentaires sont remplacés par des espaces (fins de ligne gardées) : le code qui suit un
// commentaire sur la même ligne reste contrôlé. Les chaînes sont reconnues pour ne pas prendre `'http://'`
// ou `'--'` pour un commentaire. SQL : commentaires `--` et en bloc, chaînes '...' et "..." ; TypeScript :
// commentaires `//` et en bloc, chaînes '...', "..." et `...`, échappement par `\`. Une chaîne simple non
// fermée s'arrête à la fin de la ligne. Cette lecture peut être faussée : une expression régulière littérale
// qui contient un début de commentaire ou un guillemet, un gabarit imbriqué dont l'expression contient un
// accent grave (`${"`"}`), un identifiant SQL entre crochets qui contient `/*`. `codeToCheck` la complète
// donc par les lignes brutes.
function withoutComments(text, sql) {
  const lineComment = sql ? '--' : '//';
  const quotes = sql ? `'"` : `'"\``;
  const blank = (part) => part.replace(/[^\n]/g, ' ');
  let out = '';
  let index = 0;
  while (index < text.length) {
    const char = text[index];
    let stop = index + 1;
    if (text.startsWith(lineComment, index) || text.startsWith('/*', index)) {
      const block = text[index] === '/' && text[index + 1] === '*';
      const end = text.indexOf(block ? '*/' : '\n', index + 2);
      stop = end === -1 ? text.length : block ? end + 2 : end;
      out += blank(text.slice(index, stop));
    } else if (quotes.includes(char)) {
      let cursor = index + 1;
      while (cursor < text.length && text[cursor] !== char && (char === '`' || text[cursor] !== '\n')) {
        cursor += !sql && text[cursor] === '\\' ? 2 : 1;
      }
      stop = Math.min(text[cursor] === char ? cursor + 1 : cursor, text.length);
      out += text.slice(index, stop);
    } else {
      if (!sql && char === '\\') stop = index + 2;
      out += text.slice(index, stop);
    }
    index = stop;
  }
  return out;
}

// Texte contrôlé par les règles Tx et REPLACE : union du texte sans commentaires et des lignes brutes qui ne
// commencent pas par un commentaire (`//`, `--` en SQL, `/*`, `*`). Une lecture faussée ne masque donc pas
// une ligne de code ; en contrepartie, un commentaire en fin de ligne est contrôlé avec sa ligne. Limite
// restante : une ligne de code qui commence par `*` (suite d'une multiplication) à l'intérieur d'un faux
// commentaire en bloc.
function codeToCheck(text, sql) {
  const commentLine = sql ? /^\s*(--|\/\*|\*)/ : /^\s*(\/\/|\/\*|\*)/;
  const rawLines = text.split('\n').filter((line) => !commentLine.test(line));
  return `${withoutComments(text, sql)}\n${rawLines.join('\n')}`;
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
  const code = isSource || isSql ? codeToCheck(text, isSql) : '';
  if (REPLACE.test(code)) {
    findings.push(
      `${rel} : OR REPLACE / REPLACE INTO / ON CONFLICT REPLACE interdit, contourne les triggers d'ajout seul (invariant 9)`,
    );
  }
  if (!isSource) continue;
  if (rel !== 'src/infra/db/tx.ts' && TX_FORGERIES.some((pattern) => pattern.test(code))) {
    findings.push(
      `${rel} : as Tx, <Tx>, extends Tx, alias de Tx ou import('...').Tx réservés à src/infra/db/tx.ts (invariant 9)`,
    );
  }
  const rules = rel.startsWith('src/web/') ? [...SRC_RULES, ...WEB_RULES] : SRC_RULES;
  // Un gestionnaire 404 supplémentaire échapperait au contrôle d'accès (src/http/authorize.ts).
  if (rel !== 'src/http/errors.ts' && /\bsetNotFoundHandler\s*\(/.test(text)) {
    findings.push(`${rel} : setNotFoundHandler réservé à src/http/errors.ts (invariant 7)`);
  }
  // Remplacer la synchronisation de dossier des blobs supprimerait leur durabilité sans bruit (piège A9) :
  // l'option n'est utilisée que par les tests.
  if (rel !== 'src/infra/storage/fs-blobs.ts' && /\bsyncDirectory\b/.test(text)) {
    findings.push(`${rel} : syncDirectory réservé à src/infra/storage/fs-blobs.ts et aux tests (piège A9)`);
  }
  // Drapeau de test de M3 (approbation sans scan), supprimé en M4 : son nom ne revient nulle part dans src/,
  // pas même en commentaire (piège A9).
  if (/\bapproveWithoutScanForTests\b/.test(text)) {
    findings.push(`${rel} : approveWithoutScanForTests, drapeau de test de M3 supprimé en M4 (piège A9)`);
  }
  // Les options de startServer remplacent clamd et Grype par des faux : seuls les tests les passent. Dans src/,
  // l'appel ne donne que la configuration (un objet construit ou lu ailleurs y glisserait des faux sans bruit).
  if (startServerCallsWithOptions(code) > 0 || isIndirectStartServer(code)) {
    findings.push(
      `${rel} : startServer appelé avec des options dans src/ : analyseurs de test réservés aux tests (piège A9)`,
    );
  }
  // Les mêmes options passent par ServeServiceOptions jusqu'à createServeServices puis createServeScanners :
  // seuls les fichiers de serve les manipulent.
  if (!SERVE_FILES.test(rel)) {
    for (const [pattern, name] of SERVE_OPTION_USES) {
      if (pattern.test(code)) findings.push(`${rel} : ${name} réservé aux fichiers de serve (piège A9)`);
    }
  }
  for (const [pattern, message] of rules) {
    if (pattern.test(text)) findings.push(`${rel} : ${message}`);
  }
}

/**
 * startServer appelé autrement que directement, qui échapperait au compte des arguments : arguments étalés
 * (`startServer(...args)`), `.call`, `.apply`, `.bind`, ou fonction reprise sous un autre nom.
 */
function isIndirectStartServer(code) {
  const spread = /\bstartServer\s*\(\s*\.\.\./.test(code);
  const notCalled = /\bstartServer\b(?!\s*\()/.test(code);
  return spread || notCalled;
}

/** Appels `startServer(...)` (hors déclaration) qui passent plus d'un argument : virgule au premier niveau. */
function startServerCallsWithOptions(code) {
  let count = 0;
  for (const match of code.matchAll(/(?<!function\s+)\bstartServer\s*\(/g)) {
    let depth = 1;
    for (let index = match.index + match[0].length; index < code.length && depth > 0; index++) {
      const char = code[index];
      if (char === '(' || char === '[' || char === '{') depth++;
      else if (char === ')' || char === ']' || char === '}') depth--;
      else if (char === ',' && depth === 1) {
        count++;
        break;
      }
    }
  }
  return count;
}

if (findings.length > 0) {
  process.stderr.write(`Motifs interdits (CONVENTIONS.md) :\n- ${findings.join('\n- ')}\n`);
  process.exit(1);
}
