import type { FastifyReply } from 'fastify';

/** Signal annulé si le client coupe la connexion avant d'avoir reçu la réponse. */
export function abortOnDisconnect(reply: FastifyReply): AbortSignal {
  const controller = new AbortController();
  // `close` de la requête suit aussi la fin normale du corps : seule la fermeture de la réponse avant
  // son envoi complet signale un client parti.
  reply.raw.once('close', () => {
    if (!reply.raw.writableFinished) controller.abort();
  });
  return controller.signal;
}
