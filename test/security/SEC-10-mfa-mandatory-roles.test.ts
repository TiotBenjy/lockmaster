import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createServeWeb } from '#cli/commands/serve-web.js';
import type { Role } from '#db/schema.js';
import { AuthBench } from '#test/helpers/auth-bench.js';
import { testConfig, testDeps } from '#test/helpers/deps.js';

// ADR-0010 §5 : le second facteur est obligatoire pour admin et maintainer. security.mfa_required_roles peut
// l'étendre à d'autres rôles, jamais en dispenser ces deux-là.

const INCOMPLETE = 'auth.mfa_roles_incomplete';

let bench: AuthBench;
beforeEach(() => {
  bench = new AuthBench('sec-10-mfa-roles');
  bench.addRepository('R1', 'debian');
});
afterEach(() => bench.close());

/** Assemblage réel de `serve` avec ces rôles dans la configuration. */
function assemble(roles: Role[]) {
  const config = testConfig();
  const deps = testDeps({ ...config, security: { ...config.security, mfa_required_roles: roles } });
  const { db, recorder, newId, clock } = bench;
  const web = createServeWeb({ deps: { ...deps, clock }, db, recorder, newId, notifyJobs: () => undefined });
  return { access: web.access, warnings: deps.logs.lines.filter((line) => line['event'] === INCOMPLETE) };
}

describe('rôles à second facteur obligatoire', () => {
  it.each([
    ['admin', null, []],
    ['maintainer', null, []],
    ['maintainer', 'R1', []],
    ['admin', null, ['maintainer']],
    ['uploader', null, ['uploader']],
  ] as const)('%s (dépôt %s) avec la configuration %j : exigé', async (role, repoId, roles) => {
    const { id } = await bench.addAccount('alice');
    bench.grant(id, role, repoId);
    const principal = assemble([...roles]).access.authenticate(bench.openSession(id).cookie);
    expect(principal?.mfaPending).toBe(true);
  });

  it('un rôle non privilégié et non configuré en reste dispensé', async () => {
    const { id } = await bench.addAccount('alice');
    bench.grant(id, 'uploader');
    expect(assemble([]).access.authenticate(bench.openSession(id).cookie)?.mfaPending).toBe(false);
  });

  it('signale au démarrage une configuration qui les omet', () => {
    expect(assemble(['maintainer', 'admin', 'auditor']).warnings).toEqual([]);
    expect(assemble(['auditor', 'admin']).warnings).toMatchObject([{ level: 'warn', missing: ['maintainer'] }]);
    expect(assemble([]).warnings).toMatchObject([{ missing: ['admin', 'maintainer'] }]);
  });
});
