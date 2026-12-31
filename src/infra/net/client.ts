import { lookup as dnsLookup } from 'node:dns/promises';
import type { IncomingMessage } from 'node:http';
import { Agent, request } from 'node:https';
import { isIP, type LookupFunction } from 'node:net';
import { LockmasterError } from '#domain/errors.js';
import { hostAddressOf, isPublicAddress } from './address-guard.js';
import type { AddressResolver, HttpDownload, HttpGetOptions, OutboundHttp, OutboundHttpOptions } from './types.js';

// Client HTTP sortant unique (docs/01 §3, docs/02 A11, SEC-13). `node:https` plutôt que `fetch` : son
// option `lookup` laisse valider l'adresse résolue et c'est elle que la connexion utilise, sans seconde
// résolution qu'un rebinding DNS pourrait détourner. Agent propre au client : les variables de proxy de
// l'environnement ne s'appliquent pas. TLS toujours vérifié (invariant 8). Redirections suivies à la main,
// chaque saut revalidé (https, même port, hôte de départ ou explicitement autorisé, adresse publique).

const MAX_REDIRECTS = 5;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

const netError = (code: string, message: string, cause?: unknown) => new LockmasterError(code, message, { cause });

async function systemResolve(hostname: string): Promise<readonly string[]> {
  const records = await dnsLookup(hostname, { all: true, verbatim: true });
  return records.map(({ address }) => address);
}

/** URL https sans identifiants ; sinon NET_URL_INVALID. */
function parseHttpsUrl(text: string): URL {
  let url: URL;
  try {
    url = new URL(text);
  } catch (error) {
    throw netError('NET_URL_INVALID', 'URL illisible', error);
  }
  if (url.protocol !== 'https:') throw netError('NET_URL_INVALID', 'seul https est accepté');
  if (url.username !== '' || url.password !== '') throw netError('NET_URL_INVALID', 'identifiants dans l URL');
  return url;
}

interface Hop {
  readonly signal: AbortSignal;
  readonly callerSignal: AbortSignal | undefined;
  readonly deadline: AbortSignal;
}

export function createOutboundHttp(options: OutboundHttpOptions = {}): OutboundHttp {
  const resolve: AddressResolver = options.resolve ?? systemResolve;
  const isAllowed = options.isAllowedAddress ?? isPublicAddress;
  const agentOptions: ConstructorParameters<typeof Agent>[0] = { keepAlive: false };
  // Tests seulement : remplace le magasin de certificats de Node par l'autorité de test.
  if (options.ca !== undefined) agentOptions.ca = options.ca;
  const agent = new Agent(agentOptions);

  /** Première adresse du nom, si toutes sont joignables : un nom qui en mêle une interne est refusé. */
  async function allowedAddress(hostname: string): Promise<string> {
    const addresses = await resolve(hostname);
    if (addresses.length === 0) throw netError('NET_UNAVAILABLE', 'nom d hôte sans adresse');
    if (!addresses.every((address) => isAllowed(address))) {
      throw netError('NET_ADDRESS_FORBIDDEN', 'adresse non publique');
    }
    return addresses[0] as string;
  }

  const lookup: LookupFunction = (hostname, lookupOptions, callback) => {
    allowedAddress(hostname).then(
      (address) => {
        const family = isIP(address);
        if (lookupOptions.all === true) callback(null, [{ address, family }]);
        else callback(null, address, family);
      },
      (error: NodeJS.ErrnoException) => callback(error, '', 0),
    );
  };

  function failureOf(error: unknown, hop: Hop): LockmasterError {
    if (error instanceof LockmasterError) return error;
    if (hop.deadline.aborted) return netError('NET_TIMEOUT', 'délai dépassé');
    if (hop.callerSignal?.aborted === true) return netError('NET_ABORTED', 'requête annulée');
    const code = (error as NodeJS.ErrnoException | undefined)?.code ?? 'erreur';
    return netError('NET_UNAVAILABLE', `hôte injoignable (${code})`, error);
  }

  function send(url: URL, hop: Hop): Promise<IncomingMessage> {
    const literal = hostAddressOf(url);
    if (literal !== undefined && !isAllowed(literal)) {
      return Promise.reject(netError('NET_ADDRESS_FORBIDDEN', 'adresse non publique'));
    }
    return new Promise((resolveResponse, reject) => {
      const outgoing = request(url, {
        method: 'GET',
        agent,
        lookup,
        signal: hop.signal,
        headers: { accept: '*/*', 'user-agent': 'lockmaster' },
      });
      outgoing.on('response', resolveResponse);
      outgoing.on('error', (error) => reject(failureOf(error, hop)));
      outgoing.end();
    });
  }

  async function readBody(response: IncomingMessage, maxBytes: number, hop: Hop): Promise<Uint8Array> {
    const declared = Number(response.headers['content-length']);
    if (Number.isFinite(declared) && declared > maxBytes) {
      response.destroy();
      throw netError('NET_TOO_LARGE', 'réponse trop grande');
    }
    const parts: Buffer[] = [];
    let total = 0;
    try {
      for await (const chunk of response as AsyncIterable<Buffer>) {
        total += chunk.length;
        if (total > maxBytes) {
          response.destroy();
          throw netError('NET_TOO_LARGE', 'réponse trop grande');
        }
        parts.push(chunk);
      }
    } catch (error) {
      throw failureOf(error, hop);
    }
    return new Uint8Array(Buffer.concat(parts));
  }

  /** Cible d'une redirection, revalidée ; sinon NET_REDIRECT_REFUSED. */
  function redirectTarget(response: IncomingMessage, from: URL, start: URL, hosts: ReadonlySet<string>): URL {
    const location = response.headers.location;
    // Le corps d'une redirection n'est jamais lu : couper la connexion borne aussi un corps sans fin.
    response.destroy();
    if (location === undefined) throw netError('NET_REDIRECT_REFUSED', 'redirection sans destination');
    let next: URL;
    try {
      next = parseHttpsUrl(new URL(location, from).href);
    } catch (error) {
      throw netError('NET_REDIRECT_REFUSED', 'redirection hors https', error);
    }
    const isAllowedHost = hosts.has(next.hostname) && next.port === start.port;
    if (!isAllowedHost) throw netError('NET_REDIRECT_REFUSED', 'redirection vers un autre hôte');
    return next;
  }

  return {
    async get(text: string, getOptions: HttpGetOptions): Promise<HttpDownload> {
      const start = parseHttpsUrl(text);
      const deadline = AbortSignal.timeout(getOptions.timeoutMs);
      const callerSignal = getOptions.signal;
      const signal = callerSignal === undefined ? deadline : AbortSignal.any([callerSignal, deadline]);
      const hop: Hop = { signal, callerSignal, deadline };
      const hosts = new Set([start.hostname, ...(getOptions.redirectHosts ?? []).map((host) => host.toLowerCase())]);

      let current = start;
      for (let redirects = 0; ; redirects++) {
        const response = await send(current, hop);
        const status = response.statusCode ?? 0;
        if (REDIRECT_STATUSES.has(status)) {
          if (redirects >= MAX_REDIRECTS) {
            response.destroy();
            throw netError('NET_TOO_MANY_REDIRECTS', 'trop de redirections');
          }
          current = redirectTarget(response, current, start, hosts);
          continue;
        }
        if (status !== 200) {
          response.destroy();
          throw netError('NET_HTTP_STATUS', `réponse HTTP ${status}`);
        }
        return { url: current.href, body: await readBody(response, getOptions.maxBytes, hop) };
      }
    },
  };
}
