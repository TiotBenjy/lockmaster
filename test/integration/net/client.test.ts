import { afterEach, describe, expect, it } from 'vitest';
import { LockmasterError } from '#domain/errors.js';
import { createOutboundHttp } from '#net/client.js';
import type { OutboundHttpOptions } from '#net/types.js';
import { describeOutboundHttpContract } from '#test/contracts/outbound-http.contract.js';
import type { SiteScript } from '#test/helpers/http-site.types.js';
import { type HttpsSite, SITE_HOSTNAMES, startHttpsSite, testCertificate } from '#test/helpers/https-site.js';

// Client sortant réel face à un serveur HTTPS local : les noms du site sont résolus vers 127.0.0.1 par un
// résolveur de test, et seule cette adresse est autorisée (la garde par défaut la refuserait).

const LOOPBACK = '127.0.0.1';
const testResolve = async () => [LOOPBACK];
const testOptions = (): OutboundHttpOptions => ({
  resolve: testResolve,
  isAllowedAddress: (address) => address === LOOPBACK,
  ca: testCertificate().cert,
});

describeOutboundHttpContract('node:https', async (script) => {
  const site = await startHttpsSite(script);
  return {
    http: createOutboundHttp(testOptions()),
    urlOf: (host, path) => `https://${SITE_HOSTNAMES[host]}:${site.port}${path}`,
    hostnameOf: (host) => SITE_HOSTNAMES[host],
    close: () => site.close(),
  };
});

const SCRIPT: SiteScript = { main: { '/ok': { kind: 'body', body: 'ok' } }, other: {} };
const LIMITS = { maxBytes: 1024, timeoutMs: 2_000 };

async function codeOf(promise: Promise<unknown>): Promise<string> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof LockmasterError) return error.code;
    throw error;
  }
  throw new Error('aucune erreur levée');
}

describe('client sortant : garde SSRF', () => {
  let site: HttpsSite | undefined;
  afterEach(async () => {
    await site?.close();
    site = undefined;
  });
  const okUrl = async () => {
    site = await startHttpsSite(SCRIPT);
    return `https://${SITE_HOSTNAMES.main}:${site.port}/ok`;
  };

  it('refuse un nom résolu vers une adresse interne avec la garde par défaut, sans se connecter', async () => {
    const url = await okUrl();
    const http = createOutboundHttp({ resolve: testResolve, ca: testCertificate().cert });
    expect(await codeOf(http.get(url, LIMITS))).toBe('NET_ADDRESS_FORBIDDEN');
    expect(site?.requests).toEqual([]);
  });

  it('refuse un nom dont une seule des adresses est interne', async () => {
    const url = await okUrl();
    const http = createOutboundHttp({ ...testOptions(), resolve: async () => [LOOPBACK, '10.0.0.1'] });
    expect(await codeOf(http.get(url, LIMITS))).toBe('NET_ADDRESS_FORBIDDEN');
  });

  it('se connecte à l adresse validée, sans seconde résolution (rebinding)', async () => {
    const url = await okUrl();
    const answers = [[LOOPBACK], ['169.254.169.254']];
    let calls = 0;
    const http = createOutboundHttp({
      ...testOptions(),
      resolve: async () => {
        const answer = answers[Math.min(calls, answers.length - 1)] ?? [];
        calls++;
        return answer;
      },
    });
    expect(Buffer.from((await http.get(url, LIMITS)).body).toString('utf8')).toBe('ok');
    expect(calls).toBe(1);
  });

  it('refuse une adresse IP littérale interne, même en notation décimale', async () => {
    const http = createOutboundHttp();
    expect(await codeOf(http.get('https://127.0.0.1/', LIMITS))).toBe('NET_ADDRESS_FORBIDDEN');
    expect(await codeOf(http.get('https://2130706433/', LIMITS))).toBe('NET_ADDRESS_FORBIDDEN');
    expect(await codeOf(http.get('https://[::ffff:169.254.169.254]/', LIMITS))).toBe('NET_ADDRESS_FORBIDDEN');
  });

  it('refuse un nom sans adresse (NET_UNAVAILABLE)', async () => {
    const http = createOutboundHttp({ ...testOptions(), resolve: async () => [] });
    expect(await codeOf(http.get(`https://${SITE_HOSTNAMES.main}/ok`, LIMITS))).toBe('NET_UNAVAILABLE');
  });

  it('vérifie le certificat : sans l autorité de test, la connexion est refusée (NET_UNAVAILABLE)', async () => {
    const url = await okUrl();
    const http = createOutboundHttp({ resolve: testResolve, isAllowedAddress: (address) => address === LOOPBACK });
    expect(await codeOf(http.get(url, LIMITS))).toBe('NET_UNAVAILABLE');
  });

  it('vérifie le nom du certificat', async () => {
    site = await startHttpsSite(SCRIPT);
    const http = createOutboundHttp(testOptions());
    expect(await codeOf(http.get(`https://unlisted.test:${site.port}/ok`, LIMITS))).toBe('NET_UNAVAILABLE');
  });
});

describe('client sortant : corps non lus et redirections revalidées', () => {
  let site: HttpsSite | undefined;
  afterEach(async () => {
    await site?.close();
    site = undefined;
  });
  const settle = () => new Promise((resolve) => setTimeout(resolve, 300));

  it('coupe le corps sans fin d une redirection au lieu de le lire', async () => {
    site = await startHttpsSite({
      main: {
        '/ok': { kind: 'body', body: 'ok' },
        '/away': { kind: 'redirect', host: 'main', path: '/ok', endlessBody: true },
      },
      other: {},
    });
    const http = createOutboundHttp(testOptions());
    await http.get(`https://${SITE_HOSTNAMES.main}:${site.port}/away`, LIMITS);
    await settle();
    expect(site.interrupted()).toBe(1);
  });

  it('coupe le corps sans fin d une réponse en erreur au lieu de le lire', async () => {
    site = await startHttpsSite({
      main: { '/fail': { kind: 'body', status: 500, body: 'panne', endless: true } },
      other: {},
    });
    const http = createOutboundHttp(testOptions());
    expect(await codeOf(http.get(`https://${SITE_HOSTNAMES.main}:${site.port}/fail`, LIMITS))).toBe('NET_HTTP_STATUS');
    await settle();
    expect(site.interrupted()).toBe(1);
  });

  it('refuse une redirection vers un hôte autorisé qui résout vers une adresse interne', async () => {
    site = await startHttpsSite({
      main: { '/away': { kind: 'redirect', host: 'other', path: '/x' } },
      other: { '/x': { kind: 'body', body: 'interne' } },
    });
    const http = createOutboundHttp({
      ...testOptions(),
      resolve: async (hostname) => (hostname === SITE_HOSTNAMES.other ? ['10.0.0.1'] : [LOOPBACK]),
    });
    const url = `https://${SITE_HOSTNAMES.main}:${site.port}/away`;
    const options = { ...LIMITS, redirectHosts: [SITE_HOSTNAMES.other] };
    expect(await codeOf(http.get(url, options))).toBe('NET_ADDRESS_FORBIDDEN');
    expect(site.requests).toEqual(['main /away']);
  });
});
