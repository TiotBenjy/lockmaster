import { afterEach, describe, expect, it } from 'vitest';
import { LockmasterError } from '#domain/errors.js';
import type { SiteClient, SiteClientFactory, SiteScript } from '#test/helpers/http-site.types.js';

// Suite de conformité de OutboundHttp (docs/01 §6, L) : toute implémentation, faux compris, se comporte
// ainsi face au même site scripté.

const LIMITS = { maxBytes: 1024, timeoutMs: 2_000 };

const SCRIPT: SiteScript = {
  main: {
    '/ok': { kind: 'body', body: 'bonjour' },
    '/same': { kind: 'redirect', host: 'main', path: '/ok' },
    '/chain': { kind: 'redirect', status: 301, host: 'main', path: '/same' },
    '/away': { kind: 'redirect', status: 307, host: 'other', path: '/elsewhere' },
    '/down': { kind: 'redirect', status: 308, host: 'main', path: '/ok', scheme: 'http' },
    '/loop': { kind: 'redirect', host: 'main', path: '/loop' },
    '/missing': { kind: 'body', status: 404, body: 'absent' },
    '/big': { kind: 'body', body: new Uint8Array(LIMITS.maxBytes + 1) },
    '/exact': { kind: 'body', body: new Uint8Array(LIMITS.maxBytes) },
    '/hang': { kind: 'hang' },
    '/declared': { kind: 'declared', contentLength: LIMITS.maxBytes + 1 },
    '/other-port': { kind: 'redirect', host: 'main', path: '/ok', otherPort: true },
  },
  other: { '/elsewhere': { kind: 'body', body: 'ailleurs' } },
};

async function codeOf(promise: Promise<unknown>): Promise<string> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof LockmasterError) return error.code;
    throw error;
  }
  throw new Error('aucune erreur levée');
}

export function describeOutboundHttpContract(name: string, factory: SiteClientFactory): void {
  describe(`OutboundHttp : ${name}`, () => {
    let site: (SiteClient & { close(): Promise<void> }) | undefined;
    const open = async () => {
      site = await factory(SCRIPT);
      return site;
    };
    afterEach(async () => {
      await site?.close();
      site = undefined;
    });

    it('rend le corps et l URL finale', async () => {
      const { http, urlOf } = await open();
      const download = await http.get(urlOf('main', '/ok'), LIMITS);
      expect(Buffer.from(download.body).toString('utf8')).toBe('bonjour');
      expect(download.url).toBe(urlOf('main', '/ok'));
    });

    it('accepte un corps de exactement maxBytes', async () => {
      const { http, urlOf } = await open();
      expect((await http.get(urlOf('main', '/exact'), LIMITS)).body.length).toBe(LIMITS.maxBytes);
    });

    it('suit les redirections vers le même hôte', async () => {
      const { http, urlOf } = await open();
      const download = await http.get(urlOf('main', '/chain'), LIMITS);
      expect(download.url).toBe(urlOf('main', '/ok'));
    });

    it('refuse une redirection vers un autre hôte (NET_REDIRECT_REFUSED)', async () => {
      const { http, urlOf } = await open();
      expect(await codeOf(http.get(urlOf('main', '/away'), LIMITS))).toBe('NET_REDIRECT_REFUSED');
    });

    it('suit une redirection vers un hôte explicitement autorisé', async () => {
      const { http, urlOf, hostnameOf } = await open();
      const download = await http.get(urlOf('main', '/away'), { ...LIMITS, redirectHosts: [hostnameOf('other')] });
      expect(Buffer.from(download.body).toString('utf8')).toBe('ailleurs');
      expect(download.url).toBe(urlOf('other', '/elsewhere'));
    });

    it('refuse une redirection de https vers http, même vers le même hôte', async () => {
      const { http, urlOf } = await open();
      expect(await codeOf(http.get(urlOf('main', '/down'), LIMITS))).toBe('NET_REDIRECT_REFUSED');
    });

    it('refuse une redirection vers le même hôte sur un autre port (NET_REDIRECT_REFUSED)', async () => {
      const { http, urlOf } = await open();
      expect(await codeOf(http.get(urlOf('main', '/other-port'), LIMITS))).toBe('NET_REDIRECT_REFUSED');
    });

    it('refuse dès l en-tête une taille annoncée plus grande que maxBytes, sans attendre le corps', async () => {
      const { http, urlOf } = await open();
      const started = Date.now();
      expect(await codeOf(http.get(urlOf('main', '/declared'), LIMITS))).toBe('NET_TOO_LARGE');
      expect(Date.now() - started).toBeLessThan(LIMITS.timeoutMs);
    });

    it('arrête une boucle de redirections (NET_TOO_MANY_REDIRECTS)', async () => {
      const { http, urlOf } = await open();
      expect(await codeOf(http.get(urlOf('main', '/loop'), LIMITS))).toBe('NET_TOO_MANY_REDIRECTS');
    });

    it('refuse une réponse autre que 200 (NET_HTTP_STATUS)', async () => {
      const { http, urlOf } = await open();
      expect(await codeOf(http.get(urlOf('main', '/missing'), LIMITS))).toBe('NET_HTTP_STATUS');
    });

    it('refuse un corps plus grand que maxBytes (NET_TOO_LARGE)', async () => {
      const { http, urlOf } = await open();
      expect(await codeOf(http.get(urlOf('main', '/big'), LIMITS))).toBe('NET_TOO_LARGE');
    });

    it('échoue à l échéance (NET_TIMEOUT)', async () => {
      const { http, urlOf } = await open();
      expect(await codeOf(http.get(urlOf('main', '/hang'), { ...LIMITS, timeoutMs: 200 }))).toBe('NET_TIMEOUT');
    });

    it('s annule (NET_ABORTED)', async () => {
      const { http, urlOf } = await open();
      const signal = AbortSignal.timeout(100);
      expect(await codeOf(http.get(urlOf('main', '/hang'), { ...LIMITS, signal }))).toBe('NET_ABORTED');
    });

    it('refuse une URL qui n est pas https ou qui porte des identifiants (NET_URL_INVALID)', async () => {
      const { http, urlOf } = await open();
      const plain = urlOf('main', '/ok').replace('https:', 'http:');
      const withUser = urlOf('main', '/ok').replace('https://', 'https://user@');
      expect(await codeOf(http.get(plain, LIMITS))).toBe('NET_URL_INVALID');
      expect(await codeOf(http.get(withUser, LIMITS))).toBe('NET_URL_INVALID');
      expect(await codeOf(http.get('pas une url', LIMITS))).toBe('NET_URL_INVALID');
    });
  });
}
