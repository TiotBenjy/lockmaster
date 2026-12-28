// Requête HTTP(S) sans suivi de redirection, pour constater exactement ce que répond nginx.
// Le chemin est envoyé tel quel (pas de normalisation côté client), ce qui permet d'essayer `..` et `%2e`.

import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import type { HttpRequestOptions, HttpResponse } from './http-request.types.js';

const MAX_BODY_BYTES = 64 * 1024;
const REQUEST_TIMEOUT_MS = 15_000;

function basicAuthHeader(credentials: { user: string; password: string }): string {
  const encoded = Buffer.from(`${credentials.user}:${credentials.password}`).toString('base64');
  return `Basic ${encoded}`;
}

function flattenHeaders(raw: Record<string, string | string[] | undefined>): Record<string, string> {
  const headers: Record<string, string> = {};
  for (const [name, value] of Object.entries(raw)) {
    if (value === undefined) continue;
    headers[name] = Array.isArray(value) ? value.join(', ') : value;
  }
  return headers;
}

export function httpRequestRaw(
  host: string,
  port: number,
  scheme: 'http' | 'https',
  path: string,
  options: HttpRequestOptions = {},
): Promise<HttpResponse> {
  const headers: Record<string, string> = {};
  if (options.basicAuth !== undefined) headers['authorization'] = basicAuthHeader(options.basicAuth);
  const send = scheme === 'https' ? httpsRequest : httpRequest;
  const tlsOptions: { ca?: string } = {};
  if (scheme === 'https' && options.ca !== undefined) tlsOptions.ca = options.ca;

  return new Promise((resolve, reject) => {
    const request = send(
      { host, port, path, method: options.method ?? 'GET', headers, timeout: REQUEST_TIMEOUT_MS, ...tlsOptions },
      (response) => {
        const chunks: Buffer[] = [];
        let received = 0;
        response.on('data', (chunk: Buffer) => {
          if (received >= MAX_BODY_BYTES) return;
          chunks.push(chunk);
          received += chunk.length;
        });
        response.on('end', () => {
          resolve({
            status: response.statusCode ?? 0,
            headers: flattenHeaders(response.headers),
            body: Buffer.concat(chunks).subarray(0, MAX_BODY_BYTES).toString('utf8'),
          });
        });
        response.on('error', reject);
      },
    );
    request.on('timeout', () => request.destroy(new Error(`délai dépassé : ${scheme}://${host}:${port}${path}`)));
    request.on('error', reject);
    request.end();
  });
}
