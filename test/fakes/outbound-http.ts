import { LockmasterError } from '#domain/errors.js';
import type { HttpDownload, HttpGetOptions, OutboundHttp } from '#net/types.js';
import type { SiteHost, SiteScript } from '#test/helpers/http-site.types.js';

// Faux client sortant : sert un site scripté en mémoire, avec les règles du vrai client (https seul,
// redirections vers le même hôte ou un hôte autorisé, taille, échéance, annulation). Passe la suite
// test/contracts/outbound-http.contract.ts.

const MAX_REDIRECTS = 5;

export const FAKE_HOSTNAMES: Readonly<Record<SiteHost, string>> = { main: 'feeds.example', other: 'mirror.example' };

const fail = (code: string) => new LockmasterError(code, code);

function hostOf(hostname: string): SiteHost | undefined {
  if (hostname === FAKE_HOSTNAMES.main) return 'main';
  if (hostname === FAKE_HOSTNAMES.other) return 'other';
  return undefined;
}

function parse(text: string): URL {
  let url: URL;
  try {
    url = new URL(text);
  } catch {
    throw fail('NET_URL_INVALID');
  }
  if (url.protocol !== 'https:' || url.username !== '' || url.password !== '') throw fail('NET_URL_INVALID');
  return url;
}

/** Attend l'annulation ou l'échéance, la première des deux. */
function hang(deadlineMs: number, signal: AbortSignal | undefined): Promise<never> {
  return new Promise((_resolve, reject) => {
    const timer = setTimeout(() => reject(fail('NET_TIMEOUT')), deadlineMs);
    signal?.addEventListener('abort', () => {
      clearTimeout(timer);
      reject(fail('NET_ABORTED'));
    });
  });
}

export class FakeOutboundHttp implements OutboundHttp {
  /** URL demandées, dans l'ordre. */
  readonly requested: string[] = [];
  #script: SiteScript;

  constructor(script: SiteScript) {
    this.#script = script;
  }

  /** Remplace le site servi (tests qui font évoluer un flux entre deux rafraîchissements). */
  serve(script: SiteScript): void {
    this.#script = script;
  }

  async get(text: string, options: HttpGetOptions): Promise<HttpDownload> {
    const start = parse(text);
    const hosts = new Set([start.hostname, ...(options.redirectHosts ?? [])]);
    let current = start;
    for (let redirects = 0; ; redirects++) {
      this.requested.push(current.href);
      const host = hostOf(current.hostname);
      if (host === undefined) throw fail('NET_UNAVAILABLE');
      const route = this.#script[host][current.pathname];
      if (route === undefined) throw fail('NET_HTTP_STATUS');
      if (route.kind === 'hang') return hang(options.timeoutMs, options.signal);
      if (route.kind === 'declared') {
        if (route.contentLength > options.maxBytes) throw fail('NET_TOO_LARGE');
        return hang(options.timeoutMs, options.signal);
      }
      if (route.kind === 'redirect') {
        if (redirects >= MAX_REDIRECTS) throw fail('NET_TOO_MANY_REDIRECTS');
        const next = new URL(`${route.scheme ?? 'https'}://${FAKE_HOSTNAMES[route.host]}${route.path}`);
        const isRefused = next.protocol !== 'https:' || !hosts.has(next.hostname) || route.otherPort === true;
        if (isRefused) throw fail('NET_REDIRECT_REFUSED');
        current = next;
        continue;
      }
      if ((route.status ?? 200) !== 200) throw fail('NET_HTTP_STATUS');
      const body = typeof route.body === 'string' ? new TextEncoder().encode(route.body) : route.body;
      if (body.length > options.maxBytes) throw fail('NET_TOO_LARGE');
      return { url: current.href, body: new Uint8Array(body) };
    }
  }
}
