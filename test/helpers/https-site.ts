import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer, type Server } from 'node:https';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { SiteHost, SiteRoute, SiteScript } from './http-site.types.js';

// Serveur HTTPS local qui sert un site scripté sous deux noms d'hôte, avec un certificat auto-signé créé
// pour la durée des tests (openssl, outil de test seulement). Les noms sont résolus vers 127.0.0.1 par le
// client de test, jamais par le DNS.

export const SITE_HOSTNAMES: Readonly<Record<SiteHost, string>> = { main: 'feeds.test', other: 'mirror.test' };

export interface TestCertificate {
  readonly cert: string;
  readonly key: string;
}

let certificate: TestCertificate | undefined;

/** Certificat auto-signé valable pour les deux noms du site et 127.0.0.1, créé une fois par processus. */
export function testCertificate(): TestCertificate {
  if (certificate !== undefined) return certificate;
  const dir = mkdtempSync(join(tmpdir(), 'lockmaster-tls-'));
  try {
    const keyPath = join(dir, 'server-key');
    const certPath = join(dir, 'server-cert');
    const names = `DNS:${SITE_HOSTNAMES.main},DNS:${SITE_HOSTNAMES.other},IP:127.0.0.1`;
    execFileSync(
      '/usr/bin/openssl',
      [
        'req',
        '-x509',
        '-newkey',
        'ec',
        '-pkeyopt',
        'ec_paramgen_curve:P-256',
        '-nodes',
        '-keyout',
        keyPath,
        '-out',
        certPath,
        '-days',
        '2',
        '-subj',
        `/CN=${SITE_HOSTNAMES.main}`,
        '-addext',
        `subjectAltName=${names}`,
      ],
      { stdio: 'ignore', env: { PATH: '/usr/bin:/bin' } },
    );
    certificate = { cert: readFileSync(certPath, 'utf8'), key: readFileSync(keyPath, 'utf8') };
    return certificate;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function hostOf(header: string | undefined): SiteHost | undefined {
  const name = header?.replace(/:\d+$/, '');
  if (name === SITE_HOSTNAMES.main) return 'main';
  if (name === SITE_HOSTNAMES.other) return 'other';
  return undefined;
}

export interface HttpsSite {
  readonly port: number;
  /** Chemins demandés, dans l'ordre, sous la forme `hôte chemin`. */
  readonly requests: string[];
  close(): Promise<void>;
}

/** Démarre le serveur ; un chemin absent du script reçoit 404. */
export async function startHttpsSite(script: SiteScript): Promise<HttpsSite> {
  const { cert, key } = testCertificate();
  const requests: string[] = [];
  let port = 0;
  const server: Server = createServer({ cert, key }, (request, response) => {
    const host = hostOf(request.headers.host);
    const path = request.url ?? '/';
    requests.push(`${host ?? '?'} ${path}`);
    const route: SiteRoute | undefined = host === undefined ? undefined : script[host][path];
    if (route === undefined) {
      response.writeHead(404).end();
      return;
    }
    if (route.kind === 'hang') return;
    if (route.kind === 'redirect') {
      const scheme = route.scheme ?? 'https';
      const location = `${scheme}://${SITE_HOSTNAMES[route.host]}:${port}${route.path}`;
      response.writeHead(route.status ?? 302, { location }).end();
      return;
    }
    response.writeHead(route.status ?? 200, { 'content-type': 'application/octet-stream' }).end(route.body);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  port = (server.address() as AddressInfo).port;
  return {
    port,
    requests,
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}
