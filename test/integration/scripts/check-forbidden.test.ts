import { afterEach, describe, expect, it } from 'vitest';
import { makeTree, runScript } from '../../helpers/run-script.js';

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
    ['src/db/repos/a.ts', "db.prepare('INSERT OR REPLACE INTO decision VALUES (?)');\n"],
    ['src/db/repos/a.ts', 'db.prepare(`insert or replace into audit_event VALUES (?)`);\n'],
    ['src/db/repos/a.ts', "db.prepare('REPLACE INTO decision VALUES (?)');\n"],
    ['src/db/repos/a.ts', "qb.insertInto('decision').orReplace().values(v);\n"],
    ['src/db/repos/a.ts', "qb.replaceInto('decision').values(v);\n"],
    ['src/db/migrations/0009_x.sql', 'INSERT OR REPLACE INTO setting VALUES (1);\n'],
  ])("refuse un remplacement qui contournerait un trigger d'ajout seul : %s (%#)", (path, content) => {
    const root = tree({ [path]: content });
    const result = runScript(SCRIPT, [root]);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain(path);
    expect(result.stderr).toContain('OR REPLACE');
  });

  it.each([
    ['src/audit/recorder.ts', 'const t = db as Tx;\n'],
    ['src/cli/init.ts', 'record(connection as Tx, event);\n'],
    ['src/db/repos/a.ts', 'const t = db as unknown as Tx;\n'],
  ])('refuse de fabriquer un Tx hors de src/db/tx.ts : %s (%#)', (path, content) => {
    const root = tree({ [path]: content });
    const result = runScript(SCRIPT, [root]);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain(path);
    expect(result.stderr).toContain('as Tx');
  });

  it('accepte `as Tx` dans src/db/tx.ts et un type dont le nom commence par Tx', () => {
    const root = tree({
      'src/db/tx.ts': 'return run(db, fn.bind(undefined, db as Tx));\n',
      'src/db/b.ts': 'const options = value as TxOptions;\n',
    });
    const result = runScript(SCRIPT, [root]);
    expect(result.stderr).toBe('');
    expect(result.status).toBe(0);
  });

  it('accepte la mention du remplacement dans un commentaire, et la fonction SQL replace()', () => {
    const root = tree({
      'src/db/a.ts':
        "// Sans recursive_triggers, INSERT OR REPLACE supprimerait sans trigger.\nreplace(x, 'a', 'b');\n",
      'src/db/migrations/0009_x.sql': "-- bloque aussi INSERT OR REPLACE\nSELECT replace(name, 'a', 'b') FROM t;\n",
    });
    const result = runScript(SCRIPT, [root]);
    expect(result.stderr).toBe('');
    expect(result.status).toBe(0);
  });

  it('accepte setNotFoundHandler dans src/http/errors.ts seulement', () => {
    const root = tree({ 'src/http/errors.ts': 'app.setNotFoundHandler(() => {});\n' });
    expect(runScript(SCRIPT, [root]).status).toBe(0);
  });

  it('accepte syncDirectory dans src/storage/fs-blobs.ts seulement, et dans les tests', () => {
    const root = tree({
      'src/storage/fs-blobs.ts': 'const sync = this.#options.syncDirectory ?? fsyncDirectory;\n',
      'test/integration/storage/fs-blobs.test.ts': 'new FsBlobs({ syncDirectory: async () => {} });\n',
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
