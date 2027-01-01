import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { RequestSweep } from '#auth/identity/request-sweep.js';
import { createLogger } from '#log';
import { testConfig } from '#test/helpers/deps.js';
import { DAY_MS, IdentityBench, MINUTE } from '#test/helpers/identity-bench.js';

// Balayage des demandes à 4 yeux (SEC-18) : il applique celles du seul administrateur une fois leur délai passé, et
// rappelle au journal que l'instance n'a qu'un administrateur.

let bench: IdentityBench;
let sweep: RequestSweep;
let alice: string;

beforeEach(async () => {
  vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
  bench = new IdentityBench('balayage');
  alice = await bench.established('alice', 'admin');
  sweep = new RequestSweep({ identity: bench.service, logger: createLogger(testConfig().log, bench.logs) });
});
afterEach(() => {
  sweep.stop();
  vi.useRealTimers();
  bench.close();
});

const soleAdminWarnings = () => bench.logs.lines.filter((line) => line['event'] === 'access.sole_administrator');

describe('balayage des demandes', () => {
  it('applique la demande échue au passage suivant, plus rien après l arrêt', async () => {
    const carol = await bench.established('carol');
    const dave = await bench.established('dave');
    const session = bench.session(alice);
    const groupId = bench.adminGroup();
    bench.request(session, { kind: 'member.add', groupId, accountId: carol });
    sweep.start();
    expect(bench.isMember(groupId, carol)).toBe(false);
    bench.clock.advance(DAY_MS);
    vi.advanceTimersByTime(MINUTE);
    expect(bench.isMember(groupId, carol)).toBe(true);

    bench.service.disableAccount({ kind: 'cli', actor: 'cli:test' }, carol);
    const second = bench.request(bench.session(alice), { kind: 'member.add', groupId, accountId: dave });
    sweep.stop();
    bench.clock.advance(DAY_MS);
    vi.advanceTimersByTime(10 * MINUTE);
    expect(bench.requestState(second)).toBe('pending');
  });

  it('avertit au démarrage puis chaque jour tant que l instance n a qu un administrateur', async () => {
    sweep.start();
    expect(soleAdminWarnings()).toHaveLength(1);
    vi.advanceTimersByTime(60 * MINUTE);
    expect(soleAdminWarnings()).toHaveLength(1);
    vi.advanceTimersByTime(DAY_MS);
    expect(soleAdminWarnings()).toHaveLength(2);
    await bench.established('bob', 'admin');
    vi.advanceTimersByTime(3 * DAY_MS);
    expect(soleAdminWarnings()).toHaveLength(2);
  });

  it('un passage en erreur est journalisé et n arrête pas les suivants', () => {
    const settle = vi.spyOn(bench.service, 'settle');
    settle.mockImplementationOnce(() => {
      throw new Error('base occupée');
    });
    sweep.start();
    expect(bench.logs.lines).toContainEqual(expect.objectContaining({ event: 'access.sweep_failed' }));
    vi.advanceTimersByTime(MINUTE);
    expect(settle).toHaveBeenCalledTimes(2);
  });
});
