import { type AddressInfo, connect, type Socket } from 'node:net';
import type { FastifyInstance } from 'fastify';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { AuditRecorder } from '#audit/types.js';
import { createSessionService } from '#auth/session-service.js';
import { type PasswordCheck, PasswordHasher } from '#crypto/password.js';
import { generateSecretToken } from '#crypto/tokens.js';
import { registerAuthRoutes } from '#http/auth/routes.js';
import { buildServer } from '#http/server.js';
import { testDeps } from '#test/helpers/deps.js';
import { LoginBench } from '#test/helpers/login-bench.js';
import { testPassword } from '#test/helpers/secrets.js';

// Part de chaque client dans la file scrypt (SEC-22) : un client ne la remplit pas à lui seul, et une attente
// dont le client est parti en sort. Un calcul commencé va à son terme, et son échec est compté.

const MAX_PER_CLIENT = 3;
const CSRF = generateSecretToken().token;
const TYPE = 'application/x-www-form-urlencoded';

let bench: LoginBench;
let app: FastifyInstance;
/** Calculs retenus : chacun attend d'être libéré par le test. */
let held: Array<() => void>;

/** Hacheur réel dont chaque vérification est retenue avant de commencer. */
class HeldHasher extends PasswordHasher {
  override verify(password: string, stored: string, signal?: AbortSignal): Promise<PasswordCheck> {
    return this.#hold(() => super.verify(password, stored, signal));
  }
  async #hold(run: () => Promise<PasswordCheck>): Promise<PasswordCheck> {
    await new Promise<void>((resolve) => held.push(resolve));
    return run();
  }
}

async function serve(passwords: PasswordHasher, audit: AuditRecorder = bench.recorder): Promise<void> {
  const { db, clock, recorder } = bench;
  const deps = testDeps();
  app = await buildServer(deps, {
    register: (instance) =>
      registerAuthRoutes(instance, {
        login: bench.localLogin({ passwords, recorder: audit }),
        sessions: createSessionService({ db, clock, recorder }),
        loginRatePerMinute: 100,
      }),
  });
}

beforeEach(() => {
  held = [];
  bench = new LoginBench('login-queue');
});
afterEach(async () => {
  for (const release of held) release();
  await app.close();
  bench.close();
});

const form = (username: string) => new URLSearchParams({ _csrf: CSRF, username, password: testPassword() }).toString();

function post(username: string, remoteAddress: string) {
  const headers = { 'content-type': TYPE, cookie: `__Host-lockmaster_login=${CSRF}` };
  return app.inject({ method: 'POST', url: '/login', headers, payload: form(username), remoteAddress });
}

const params = { N: 2 ** 10, r: 8, p: 1 };

describe('places par client', () => {
  it('refuse en 429 au-delà de sa part, sans gêner un autre client, et rend les places', async () => {
    await bench.addAccount('alice');
    await serve(new HeldHasher({ threadPoolSize: 5, concurrency: 3, params }));
    const first = Array.from({ length: MAX_PER_CLIENT }, (_, index) => post('alice', `2001:db8::${index + 1}`));
    await expect.poll(() => held.length).toBe(MAX_PER_CLIENT);

    const refused = await post('alice', '2001:db8::ffff');
    expect(refused.statusCode).toBe(429);
    expect(refused.headers['retry-after']).toBe('5');
    const other = post('alice', '192.0.2.9');
    await expect.poll(() => held.length).toBe(MAX_PER_CLIENT + 1);

    for (const release of held.splice(0)) release();
    for (const reply of await Promise.all([...first, other])) expect(reply.statusCode).toBe(401);
    const again = post('alice', '2001:db8::1');
    await expect.poll(() => held.length).toBe(1);
    held.pop()?.();
    expect((await again).statusCode).toBe(401);
  });
});

describe('erreur interne', () => {
  it('rend les places du client quand la connexion échoue en 500', async () => {
    let isAuditDown = true;
    const audit: AuditRecorder = {
      record: (t, event) => {
        if (isAuditDown) throw new Error('audit indisponible');
        return bench.recorder.record(t, event);
      },
    };
    await serve(bench.passwords, audit);
    const fillShare = async () => {
      const replies = await Promise.all(Array.from({ length: MAX_PER_CLIENT }, () => post('personne', '192.0.2.9')));
      return replies.map((reply) => reply.statusCode);
    };
    expect(await fillShare()).toEqual([500, 500, 500]);
    isAuditDown = false;
    expect(await fillShare()).toEqual([401, 401, 401]);
  });
});

describe('client parti', () => {
  /** Une seule place, déjà prise par un calcul qui dure : les essais suivants attendent dans la file. */
  class OneSlotHasher extends PasswordHasher {
    readonly signals: Array<AbortSignal | undefined> = [];
    constructor() {
      super({ threadPoolSize: 3, concurrency: 1, params: { N: 2 ** 17, r: 8, p: 1 } });
    }
    override verifyDummy(password: string, signal?: AbortSignal): Promise<PasswordCheck> {
      this.signals.push(signal);
      return super.verifyDummy(password, signal);
    }
  }

  async function send(username: string): Promise<Socket> {
    const { port } = app.server.address() as AddressInfo;
    const body = form(username);
    const lines = [
      ...['POST /login HTTP/1.1', 'Host: x', `Content-Type: ${TYPE}`, `Cookie: __Host-lockmaster_login=${CSRF}`],
      ...[`Content-Length: ${body.length}`, '', body],
    ];
    const socket = connect(port, '127.0.0.1');
    socket.on('error', () => undefined);
    socket.write(lines.join('\r\n'));
    return socket;
  }

  it('sort de la file une attente abandonnée, mais compte un calcul commencé', async () => {
    const passwords = new OneSlotHasher();
    await serve(passwords);
    await app.listen({ host: '127.0.0.1', port: 0 });

    const running = await send('premier');
    await expect.poll(() => passwords.signals.length).toBe(1);
    const waiting = await send('second');
    await expect.poll(() => passwords.signals.length).toBe(2);
    waiting.destroy();
    running.destroy();
    await expect.poll(() => passwords.signals.every((signal) => signal?.aborted === true)).toBe(true);

    await expect.poll(() => bench.audit().length, { timeout: 10_000 }).toBe(1);
    // La place est libre aussitôt : l'essai suivant est le seul autre à être calculé et audité.
    expect((await post('troisieme', '192.0.2.9')).statusCode).toBe(401);
    expect(bench.auditActions()).toEqual(['login.failure', 'login.failure']);
  });
});
