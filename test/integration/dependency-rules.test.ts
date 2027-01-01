import { spawnSync } from 'node:child_process';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { makeTree, REPO_ROOT } from '#test/helpers/run-script.js';

// Les règles de couches (.dependency-cruiser.cjs, docs/01 §6) sont vérifiées sur des arborescences
// minimales : chaque règle doit refuser l'import qu'elle interdit.
const DEPCRUISE = join(REPO_ROOT, 'node_modules', 'dependency-cruiser', 'bin', 'dependency-cruiser.mjs');
const CONFIG = join(REPO_ROOT, '.dependency-cruiser.cjs');
const TSCONFIG = JSON.stringify({
  compilerOptions: { module: 'nodenext', moduleResolution: 'nodenext', strict: true },
});

const cleanups: Array<() => void> = [];
afterEach(() => {
  for (const cleanup of cleanups.splice(0)) cleanup();
});

function cruise(files: Record<string, string>) {
  const { root, cleanup } = makeTree({ 'tsconfig.json': TSCONFIG, ...files });
  cleanups.push(cleanup);
  const result = spawnSync(process.execPath, [DEPCRUISE, 'src', '--config', CONFIG, '--output-type', 'err'], {
    cwd: root,
    encoding: 'utf8',
    shell: false,
    timeout: 60_000,
  });
  return { status: result.status, output: `${result.stdout}${result.stderr}` };
}

const exporting = 'export const x = 1;\n';

describe('règles de couches (dependency-cruiser)', () => {
  it.each([
    [
      'pure-core-no-node-io',
      { 'src/domain/a.ts': "import { readFileSync } from 'node:fs';\nexport const a = readFileSync;\n" },
    ],
    [
      'pure-core-no-io-module',
      {
        'src/formats/a.ts': "import { x } from '../infra/db/b.js';\nexport const a = x;\n",
        'src/infra/db/b.ts': exporting,
      },
    ],
    [
      'infra-no-module',
      {
        'src/infra/a.ts': "import { x } from '../modules/audit/b.js';\nexport const a = x;\n",
        'src/modules/audit/b.ts': exporting,
      },
    ],
    [
      'infra-no-module',
      { 'src/infra/a.ts': "import { x } from '../app.js';\nexport const a = x;\n", 'src/app.ts': exporting },
    ],
    [
      'modules-no-entry',
      {
        'src/modules/audit/a.ts': "import { x } from '../../http/b.js';\nexport const a = x;\n",
        'src/http/b.ts': exporting,
      },
    ],
    [
      'signer-isolated',
      {
        'src/signer/a.ts': "import { x } from '../modules/audit/b.js';\nexport const a = x;\n",
        'src/modules/audit/b.ts': exporting,
      },
    ],
    [
      'http-web-no-db',
      {
        'src/http/a.ts': "import { x } from '../infra/db/b.js';\nexport const a = x;\n",
        'src/infra/db/b.ts': exporting,
      },
    ],
    [
      'only-signer-imports-signer',
      {
        'src/modules/publish/a.ts': "import { x } from '../../signer/b.js';\nexport const a = x;\n",
        'src/signer/b.ts': exporting,
      },
    ],
    [
      'only-signer-imports-signer',
      { 'src/main.ts': "import { x } from './signer/b.js';\nexport const a = x;\n", 'src/signer/b.ts': exporting },
    ],
    [
      'signer-isolated',
      {
        'src/signer/a.ts': "import { x } from '../infra/db/b.js';\nexport const a = x;\n",
        'src/infra/db/b.ts': exporting,
      },
    ],
    [
      'signer-isolated-transitive',
      {
        'src/signer/a.ts': "import { x } from '../config/b.js';\nexport const a = x;\n",
        'src/config/b.ts': "import { y } from '../infra/net/c.js';\nexport const x = y;\n",
        'src/infra/net/c.ts': 'export const y = 1;\n',
      },
    ],
    ['signer-no-network-api', { 'src/signer/a.ts': "import http from 'node:http';\nexport const a = http;\n" }],
    [
      'web-client-isolated',
      {
        'src/web/client/a.ts': "import { x } from '../../config/b.js';\nexport const a = x;\n",
        'src/config/b.ts': exporting,
      },
    ],
    [
      'web-client-isolated',
      {
        'src/web/client/a.ts': "import type { T } from '../../config/b.js';\nexport const a: T = 1;\n",
        'src/config/b.ts': 'export type T = number;\n',
      },
    ],
    [
      'web-client-contracts-type-only',
      {
        'src/web/client/a.ts': "import { x } from '../contracts/b.types.js';\nexport const a = x;\n",
        'src/web/contracts/b.types.ts': exporting,
      },
    ],
    [
      'web-contracts-isolated',
      {
        'src/web/contracts/a.types.ts': "import type { T } from '../../config/b.js';\nexport type A = T;\n",
        'src/config/b.ts': 'export type T = number;\n',
      },
    ],
    [
      'web-contracts-isolated',
      { 'src/web/contracts/a.types.ts': "import type { Stats } from 'node:fs';\nexport type A = Stats;\n" },
    ],
    ['web-client-no-node', { 'src/web/client/a.ts': "import { join } from 'node:path';\nexport const a = join;\n" }],
    [
      'rpm-worker-inspection-only-pool',
      {
        'src/modules/publish/a.ts':
          "import { x } from '../../formats/rpm/inspected-rpm-from-worker.js';\nexport const a = x;\n",
        'src/formats/rpm/inspected-rpm-from-worker.ts': exporting,
      },
    ],
    [
      'rpm-inspection-registry-private',
      {
        'src/modules/pipeline/sandbox/pool.ts':
          "import { x } from '../../../formats/rpm/inspected-rpm.js';\nexport const a = x;\n",
        'src/formats/rpm/inspected-rpm.ts': exporting,
      },
    ],
    [
      'sandbox-no-secrets',
      {
        'src/modules/pipeline/sandbox/a.ts': "import { x } from '../../../infra/crypto/b.js';\nexport const a = x;\n",
        'src/infra/crypto/b.ts': exporting,
      },
    ],
    [
      'targets-independent',
      {
        'src/modules/publish/targets/local.ts': "import { x } from './rsync.js';\nexport const a = x;\n",
        'src/modules/publish/targets/rsync.ts': exporting,
      },
    ],
    [
      'no-circular',
      {
        'src/a.ts': "import { b } from './b.js';\nexport const a = b;\n",
        'src/b.ts': "import { a } from './a.js';\nexport const b = a;\n",
      },
    ],
  ])("la règle %s refuse l'import interdit", (rule, files) => {
    const result = cruise(files);
    expect(result.status).not.toBe(0);
    expect(result.output).toContain(rule);
  });

  // Alias `#module/*` (package.json "imports", CONVENTIONS.md) : la règle porte sur le chemin résolu, et
  // un import que dependency-cruiser ne résout pas fait échouer la vérification au lieu de passer inaperçu.
  const ALIASES = JSON.stringify({
    type: 'module',
    imports: { '#log': './src/infra/log.ts', '#db/*': './src/infra/db/*', '#signer/*': './src/signer/*' },
  });

  it.each([
    [
      'only-signer-imports-signer',
      {
        'src/modules/publish/a.ts': "import { x } from '#signer/b.js';\nexport const a = x;\n",
        'src/signer/b.ts': exporting,
      },
    ],
    [
      'http-web-no-db',
      { 'src/http/a.ts': "import { x } from '#db/b.js';\nexport const a = x;\n", 'src/infra/db/b.ts': exporting },
    ],
    ['not-to-unresolvable', { 'src/http/a.ts': "import { x } from '#nope/b.js';\nexport const a = x;\n" }],
    ['not-to-unresolvable', { 'src/http/a.ts': "import { x } from './missing.js';\nexport const a = x;\n" }],
  ])("par alias : la règle %s refuse l'import interdit", (rule, files) => {
    const result = cruise({ 'package.json': ALIASES, ...files });
    expect(result.status).not.toBe(0);
    expect(result.output).toContain(rule);
  });

  it('accepte un alias exact vers un fichier racine (#log)', () => {
    const result = cruise({
      'package.json': ALIASES,
      'src/http/a.ts': "import { x } from '#log';\nexport const a = x;\n",
      'src/infra/log.ts': exporting,
    });
    expect(result.output).not.toContain('error');
    expect(result.status).toBe(0);
  });

  it('accepte un contrat web importé comme type par le serveur et par le navigateur', () => {
    const result = cruise({
      'src/web/contracts/progress.types.ts':
        "import type { Step } from './step.types.js';\nexport interface Progress { step: Step }\n",
      'src/web/contracts/step.types.ts': "export type Step = 'cve' | 'policy';\n",
      'src/web/client/a.ts':
        "import type { Progress } from '../contracts/progress.types.js';\nexport const a: Progress = { step: 'cve' };\n",
      'src/http/b.ts':
        "import type { Progress } from '../web/contracts/progress.types.js';\nexport const b: Progress = { step: 'cve' };\n",
    });
    expect(result.output).not.toContain('error');
    expect(result.status).toBe(0);
  });

  it('accepte les imports autorisés', () => {
    const result = cruise({
      'src/modules/publish/targets/local.ts': "import type { T } from './types.js';\nexport const a: T = 1;\n",
      'src/modules/publish/targets/types.ts': 'export type T = number;\n',
      'src/http/a.ts': "import { x } from '../infra/signer-client/b.js';\nexport const a = x;\n",
      'src/infra/signer-client/b.ts': exporting,
      'src/signer/a.ts': "import { createServer } from 'node:net';\nexport const a = createServer;\n",
    });
    expect(result.output).not.toContain('error');
    expect(result.status).toBe(0);
  });
});
