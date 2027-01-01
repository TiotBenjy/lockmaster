import { afterEach, describe, expect, it } from 'vitest';
import { makeTree, runScript } from '#test/helpers/run-script.js';

const SCRIPT = 'scripts/check-forbidden.mjs';
// Caractères interdits construits par leur point de code : jamais écrits en clair (CONVENTIONS.md).
const EM_DASH = String.fromCodePoint(0x2014);
const ELLIPSIS = String.fromCodePoint(0x2026);
const CURLY_OPEN = String.fromCodePoint(0x201c);
const CURLY_CLOSE = String.fromCodePoint(0x201d);

const cleanups: Array<() => void> = [];
afterEach(() => {
  for (const cleanup of cleanups.splice(0)) cleanup();
});

function tree(files: Record<string, string>): string {
  const { root, cleanup } = makeTree(files);
  cleanups.push(cleanup);
  return root;
}

describe('scripts/check-forbidden.mjs', () => {
  it('accepte une arborescence propre', () => {
    const root = tree({ 'src/a.ts': "import { execFile } from 'node:child_process';\nexport const x = 1;\n" });
    const result = runScript(SCRIPT, [root]);
    expect(result.stderr).toBe('');
    expect(result.status).toBe(0);
  });

  it.each([
    ['src/a.ts', "import cp from 'node:child_process';\ncp.exec('ls');\n", 'exec'],
    ['src/a.ts', 'const run = { shell: true };\n', 'shell'],
    ['src/a.ts', 'eval("1");\n', 'eval'],
    ['src/a.ts', 'const f = new Function("return 1");\n', 'new Function'],
    ['src/a.ts', "import vm from 'node:vm';\n", 'node:vm'],
    ['src/a.tsx', 'const p = { dangerouslySetInnerHTML: {} };\n', 'dangerouslySetInnerHTML'],
    ['src/a.ts', 'process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";\n', 'TLS'],
    ['src/a.ts', 'const o = { rejectUnauthorized: false };\n', 'TLS'],
    ['src/web/p.tsx', 'const a = <div x-html="v" />;\n', 'x-html'],
    ['src/web/p.tsx', 'const a = <div hx-on:click="v" />;\n', 'hx-on'],
    ['src/web/p.tsx', 'const a = <div style="color: red" />;\n', 'style'],
    ['src/web/client/a.ts', "import Alpine from 'alpinejs';\n", 'alpinejs'],
    ['src/http/routes/x.ts', 'app.setNotFoundHandler(() => {});\n', 'setNotFoundHandler'],
    ['src/app.ts', 'new FsBlobs({ blobsDir, tmpDir, random, syncDirectory: async () => {} });\n', 'syncDirectory'],
    ['src/cli/commands/serve.ts', 'await startServer(config, { scanners: fakes });\n', 'startServer'],
    ['src/cli/commands/serve-services.ts', 'approveWithoutScanForTests: true,\n', 'approveWithoutScanForTests'],
    [
      'src/cli/commands/serve-services.ts',
      "approveWithoutScanForTests: env['LKM_TEST'] === '1',\n",
      'approveWithoutScanForTests',
    ],
    ['src/modules/pipeline/ingest.ts', 'deps.approveWithoutScanForTests = true;\n', 'approveWithoutScanForTests'],
    ['src/cli/commands/serve.ts', "await startServer(cfg, JSON.parse(process.env['X'] ?? '{}'));\n", 'startServer'],
    ['src/main.ts', 'await startServer(loadConfig(path), options);\n', 'startServer'],
    ['src/main.ts', 'await startServer(...[loadConfig(path), options]);\n', 'startServer'],
    ['src/main.ts', 'await startServer.call(null, loadConfig(path), options);\n', 'startServer'],
    ['src/main.ts', 'const start = startServer;\nawait start(config, options);\n', 'startServer'],
    [
      'src/cli/commands/other.ts',
      "import type { ServeServiceOptions } from './serve-services.types.js';\n",
      'ServeServiceOptions',
    ],
    ['src/cli/commands/serve-lanes.ts', 'const fakes = options.scanners;\n', 'options.scanners'],
    ['src/app.ts', 'const services = createServeServices(deps, db, signer, { scanners });\n', 'createServeServices'],
    ['src/app.ts', 'const scanners = createServeScanners(deps, { scanners: fakes });\n', 'createServeScanners'],
  ])('refuse %s contenant un motif interdit (%#)', (path, content, label) => {
    const root = tree({ [path]: content });
    const result = runScript(SCRIPT, [root]);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain(path);
    expect(result.stderr.toLowerCase()).toContain(label.toLowerCase());
  });

  it('refuse les caractères typographiques interdits dans les fichiers texte du projet', () => {
    const root = tree({ 'docs/x.md': `Titre ${EM_DASH} sous-titre\n`, 'deploy/a.conf': `ok${ELLIPSIS}\n` });
    const result = runScript(SCRIPT, [root]);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('docs/x.md');
    expect(result.stderr).toContain('U+2014');
    expect(result.stderr).toContain('deploy/a.conf');
  });

  it.each([
    ['src/infra/db/repos/a.ts', "db.prepare('INSERT OR REPLACE INTO decision VALUES (?)');\n"],
    ['src/infra/db/repos/a.ts', 'db.prepare(`insert or replace into audit_event VALUES (?)`);\n'],
    ['src/infra/db/repos/a.ts', "db.prepare('REPLACE INTO decision VALUES (?)');\n"],
    ['src/infra/db/repos/a.ts', "qb.insertInto('decision').orReplace().values(v);\n"],
    ['src/infra/db/repos/a.ts', "qb.replaceInto('decision').values(v);\n"],
    ['src/infra/db/migrations/0009_x.sql', 'INSERT OR REPLACE INTO setting VALUES (1);\n'],
    ['src/infra/db/migrations/0009_x.sql', 'CREATE TABLE t (a TEXT UNIQUE ON CONFLICT REPLACE);\n'],
    ['src/infra/db/migrations/0009_x.sql', 'CREATE TABLE t (a TEXT,\n  UNIQUE (a) ON  CONFLICT\n  replace);\n'],
    ['src/infra/db/migrations/0009_x.sql', "SELECT '--'; INSERT OR REPLACE INTO t VALUES (1);\n"],
    ['src/infra/db/migrations/0009_x.sql', '/* note */ INSERT OR REPLACE INTO t VALUES (1);\n'],
    ['src/infra/db/repos/a.ts', "db.exec('CREATE TABLE t (a UNIQUE ON CONFLICT REPLACE)');\n"],
    ['src/infra/db/repos/a.ts', "/* note */ db.prepare('INSERT OR REPLACE INTO t VALUES (1)');\n"],
    ['src/infra/db/repos/a.ts', "const u = 'http://x'; db.prepare('INSERT OR REPLACE INTO t VALUES (1)');\n"],
    ['src/infra/db/migrations/0009_x.sql', 'CREATE TABLE [x/*] (a UNIQUE ON CONFLICT REPLACE); -- */\n'],
    ['src/infra/db/migrations/0009_x.sql', 'SELECT 1; -- INSERT OR REPLACE en fin de ligne\n'],
  ])("refuse un remplacement qui contournerait un trigger d'ajout seul : %s (%#)", (path, content) => {
    const root = tree({ [path]: content });
    const result = runScript(SCRIPT, [root]);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain(path);
    expect(result.stderr).toContain('OR REPLACE');
  });

  it.each([
    ['src/modules/audit/recorder.ts', 'const t = db as Tx;\n'],
    ['src/cli/init.ts', 'record(connection as Tx, event);\n'],
    ['src/infra/db/repos/a.ts', 'const t = db as unknown as Tx;\n'],
    ['src/modules/audit/recorder.ts', 'const t = <Tx>db;\n'],
    ['src/modules/audit/recorder.ts', 'record(<Tx>db, event);\n'],
    ['src/modules/audit/recorder.ts', 'return < Tx >db;\n'],
    ['src/modules/audit/recorder.ts', "import type { Tx as T } from '../db/tx.js';\nconst t = db as unknown as T;\n"],
    ['src/modules/audit/recorder.ts', "import { type Tx as Transaction } from '../db/tx.js';\n"],
    ['src/modules/audit/recorder.ts', "import type {\n  Other,\n  Tx as T,\n} from '../db/tx.js';\n"],
    ['src/modules/audit/recorder.ts', "export type { Tx as T } from '../db/tx.js';\n"],
    ['src/modules/audit/recorder.ts', "const t = db as import('../db/tx.js').Tx;\n"],
    ['src/modules/audit/recorder.ts', "import * as tx from '../db/tx.js';\nconst t = db as tx.Tx;\n"],
    ['src/modules/audit/recorder.ts', 'type Handle = Tx;\nconst t = db as unknown as Handle;\n'],
    ['src/modules/audit/recorder.ts', '/* note */ const t = db as Tx;\n'],
    ['src/modules/audit/recorder.ts', '/*\n * note\n */ const t = db as Tx;\n'],
    ['src/modules/audit/recorder.ts', 'class A {\n  *rows() {\n    yield db as Tx;\n  }\n}\n'],
    ['src/modules/audit/recorder.ts', "const u = 'http://x'; const t = db as Tx;\n"],
    ['src/modules/audit/recorder.ts', 'const t = db as (Tx);\n'],
    ['src/modules/audit/recorder.ts', 'const t = db as ( Tx );\n'],
    ['src/modules/audit/recorder.ts', 'interface Handle extends Tx {}\nconst t = db as unknown as Handle;\n'],
    // Lectures faussées par une expression régulière ou un gabarit imbriqué : la ligne brute reste contrôlée.
    ['src/modules/audit/recorder.ts', 'const re = /[/*]/;\nconst t = db as Tx;\n// */\n'],
    ['src/modules/audit/recorder.ts', 'const re = /[//]/; const t = db as Tx;\n'],
    // Gabarit imbriqué dont l'expression contient un accent grave, écrit en deux morceaux pour le lint.
    ['src/modules/audit/recorder.ts', ['const x = `$', '{"`"}`; const y = "//"; const t = db as Tx;\n'].join('')],
    // Un commentaire en fin de ligne ne masque pas la ligne : il est contrôlé avec elle.
    ['src/modules/audit/recorder.ts', 'const a = 1; // db as Tx\n'],
  ])('refuse de fabriquer un Tx hors de src/infra/db/tx.ts : %s (%#)', (path, content) => {
    const root = tree({ [path]: content });
    const result = runScript(SCRIPT, [root]);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain(path);
    expect(result.stderr).toContain('as Tx');
  });

  it('accepte `as Tx` dans src/infra/db/tx.ts et un type dont le nom commence par Tx', () => {
    const root = tree({
      'src/infra/db/tx.ts': 'return run(db, fn.bind(undefined, db as Tx));\n',
      'src/infra/db/b.ts': 'const options = value as TxOptions;\n',
    });
    const result = runScript(SCRIPT, [root]);
    expect(result.stderr).toBe('');
    expect(result.status).toBe(0);
  });

  it("accepte l'usage ordinaire du type Tx et les commentaires qui en parlent", () => {
    const root = tree({
      'src/modules/audit/recorder.ts': [
        "import type { Tx, TxOptions as Options } from '../db/tx.js';",
        '// db as Tx, <Tx>db, import type { Tx as T }',
        '/* db as Tx */',
        '/**',
        ' * const t = db as Tx;',
        ' */',
        'export function record(tx: Tx, rows: Array<Tx>, next: Promise<Tx>): Map<string, Tx> {',
        '  return withTx<Tx>(tx); // fin de ligne',
        '}',
        "const url = 'http://exemple/'; // commentaire",
        'const quote = "/* pas un commentaire */";',
        '',
      ].join('\n'),
    });
    const result = runScript(SCRIPT, [root]);
    expect(result.stderr).toBe('');
    expect(result.status).toBe(0);
  });

  it('accepte la mention du remplacement dans un commentaire, et la fonction SQL replace()', () => {
    const root = tree({
      'src/infra/db/a.ts': [
        '// Sans recursive_triggers, INSERT OR REPLACE supprimerait sans trigger.',
        "replace(x, 'a', 'b'); // remplacement",
        '/* REPLACE INTO */ const y = 1;',
        '',
      ].join('\n'),
      'src/infra/db/migrations/0009_x.sql': [
        '-- bloque aussi INSERT OR REPLACE et ON CONFLICT REPLACE',
        "SELECT replace(name, 'a', 'b') FROM t; -- remplacement",
        '/* REPLACE INTO */',
        'INSERT INTO t VALUES (1) ON CONFLICT (a) DO UPDATE SET b = 1;',
        'INSERT INTO t VALUES (2) ON CONFLICT DO NOTHING;',
        '',
      ].join('\n'),
    });
    const result = runScript(SCRIPT, [root]);
    expect(result.stderr).toBe('');
    expect(result.status).toBe(0);
  });

  it('accepte setNotFoundHandler dans src/http/errors.ts seulement', () => {
    const root = tree({ 'src/http/errors.ts': 'app.setNotFoundHandler(() => {});\n' });
    expect(runScript(SCRIPT, [root]).status).toBe(0);
  });

  it('accepte syncDirectory dans src/infra/storage/fs-blobs.ts seulement, et dans les tests', () => {
    const root = tree({
      'src/infra/storage/fs-blobs.ts': 'const sync = this.#options.syncDirectory ?? fsyncDirectory;\n',
      'test/integration/storage/fs-blobs.test.ts': 'new FsBlobs({ syncDirectory: async () => {} });\n',
    });
    const result = runScript(SCRIPT, [root]);
    expect(result.stderr).toBe('');
    expect(result.status).toBe(0);
  });

  // Drapeau de test de M3 (approbation sans scan), supprimé en M4 : son nom ne revient nulle part dans src/,
  // même dans les fichiers qui le portaient et sous les formes qu'ils acceptaient.
  it.each([
    ['src/modules/pipeline/ingest.types.ts', 'interface D {\n  approveWithoutScanForTests: boolean;\n}\n'],
    ['src/modules/pipeline/ingest.ts', "if (deps.approveWithoutScanForTests) state = 'approved';\n"],
    ['src/modules/pipeline/run.ts', '// approveWithoutScanForTests\nexport const x = 1;\n'],
    ['src/cli/commands/serve-services.types.ts', 'interface O {\n  approveWithoutScanForTests?: boolean;\n}\n'],
    [
      'src/cli/commands/serve-services.ts',
      'const d = {\n  approveWithoutScanForTests: options.approveWithoutScanForTests === true,\n};\n',
    ],
  ])('refuse le drapeau de test de M3, supprimé : %s (%#)', (path, content) => {
    const root = tree({ [path]: content });
    const result = runScript(SCRIPT, [root]);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain(path);
    expect(result.stderr).toContain('approveWithoutScanForTests');
  });

  it('accepte startServer avec sa seule configuration dans src/, ses options dans les tests et dans serve*', () => {
    const root = tree({
      'src/cli/commands/serve.ts': 'const running = await startServer(loadContextConfig(ctx));\n',
      'test/integration/cli/serve-upload.test.ts': 'await startServer(config, { scanners: fakes });\n',
      'test/e2e/support/a.ts': 'await startServer(...[c, o]);\nawait startServer.call(null, c, o);\n',
      'test/unit/cli/b.test.ts': 'const s = createServeScanners(deps, { scanners } satisfies ServeServiceOptions);\n',
      'src/cli/commands/serve-scanners.ts':
        'export function createServeScanners(d: D, options: ServeServiceOptions) {\n  return options.scanners;\n}\n',
      'src/cli/commands/serve-services.ts': 'const scanners = createServeScanners(deps, options);\n',
    });
    const result = runScript(SCRIPT, [root]);
    expect(result.stderr).toBe('');
    expect(result.status).toBe(0);
  });

  it('ignore les fichiers tiers vendorisés, les licences et node_modules', () => {
    const root = tree({
      'src/web/static/fonts/README.md': `${EM_DASH}\n`,
      'src/web/static/vendor/htmx.js': 'eval("x")\n',
      'LICENSE-x.txt': `${CURLY_OPEN}quoted${CURLY_CLOSE}\n`,
      'node_modules/a/index.ts': 'eval("1")\n',
    });
    const result = runScript(SCRIPT, [root]);
    expect(result.stderr).toBe('');
    expect(result.status).toBe(0);
  });

  it('ignore les répertoires cachés de configuration locale, mais contrôle .github', () => {
    const local = tree({ '.local-tool/notes.md': `${EM_DASH}\n` });
    expect(runScript(SCRIPT, [local]).status).toBe(0);
    const github = tree({ '.github/workflows/ci.yml': `name: ci ${EM_DASH}\n` });
    const result = runScript(SCRIPT, [github]);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('.github/workflows/ci.yml');
  });

  it('le dépôt lui-même respecte toutes les règles', () => {
    const result = runScript(SCRIPT, []);
    expect(result.stderr).toBe('');
    expect(result.status).toBe(0);
  });
});
