import type { HttpProbe, HttpProbeOptions } from './verify.types.js';

// Lecture HTTP d'un fichier servi par le serveur de dépôt (vérification après bascule, ADR-0003 étape 5).
// Le `public_url` vient de la configuration de l'opérateur : exempté de la garde SSRF (ADR-0003), mais
// sans redirection, avec un délai et une taille bornés, et TLS vérifié par défaut (invariant 8).

async function readBounded(response: Response, maxBytes: number): Promise<Uint8Array | null> {
  if (response.body === null) return new Uint8Array(0);
  const parts: Uint8Array[] = [];
  let total = 0;
  for await (const chunk of response.body) {
    total += chunk.length;
    if (total > maxBytes) return null;
    parts.push(chunk);
  }
  return new Uint8Array(Buffer.concat(parts));
}

export function createHttpProbe(options: HttpProbeOptions): HttpProbe {
  return {
    async get(url, signal) {
      const deadline = AbortSignal.timeout(options.timeoutMs);
      let requestSignal = deadline;
      if (signal !== undefined) requestSignal = AbortSignal.any([signal, deadline]);
      try {
        const response = await fetch(url, { redirect: 'error', cache: 'no-store', signal: requestSignal });
        if (response.status !== 200) {
          await response.body?.cancel();
          return null;
        }
        return await readBounded(response, options.maxBytes);
      } catch {
        // Hôte injoignable, délai dépassé, redirection, TLS refusé : écart signalé par l'appelant.
        return null;
      }
    },
  };
}
