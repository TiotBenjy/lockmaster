import { apkKeyFingerprint } from '#crypto/apk-rsa.js';
import { openPgpFingerprint } from '#crypto/openpgp.js';
import { findRepository, listChannels, type RepositoryRecord } from '#db/repos/repositories.js';
import { buildClientSetup, clientOfFormat } from '#domain/client-setup.js';
import type { SetupKeySource } from '#domain/client-setup.types.js';
import { LockmasterError } from '#domain/errors.js';
import type { ClientSetupDeps, ClientSetupRequest, RepositoryClientSetup } from './client-setup.types.js';

// Configuration client d'un dépôt (docs/06 §2, `GET /repos/:repo/client-setup`) : lit le dépôt, ses canaux et
// sa clé publique active, choisit la cible, et laisse le domaine écrire les instructions. Lecture seule : aucun
// secret n'est lu, les identifiants d'un dépôt privé restent des marqueurs.

const keyUnavailable = (repository: RepositoryRecord, reason: string) =>
  new LockmasterError('CLIENT_SETUP_KEY_UNAVAILABLE', `dépôt ${repository.name} : ${reason}`);

async function computedFingerprint(repository: RepositoryRecord, publicKey: string): Promise<string> {
  try {
    if (repository.format === 'apk') return apkKeyFingerprint(publicKey);
    return await openPgpFingerprint(publicKey);
  } catch {
    throw keyUnavailable(repository, 'clé publique illisible');
  }
}

/** Clé active, dont l'empreinte affichée est bien celle de la clé rendue (SEC-03). */
async function activeKey(repository: RepositoryRecord): Promise<SetupKeySource> {
  const key = repository.signingKey;
  if (key === null || key.state !== 'active') {
    throw keyUnavailable(repository, 'aucune clé active');
  }
  if ((await computedFingerprint(repository, key.publicKey)) !== key.fingerprint) {
    throw keyUnavailable(repository, "l'empreinte enregistrée n'est pas celle de la clé publique");
  }
  return key;
}

/** Cible demandée, sinon la principale : la première de la configuration (docs/06 §3). */
function chooseEndpoint(deps: ClientSetupDeps, target: string | undefined): ClientSetupDeps['endpoints'][number] {
  const [main] = deps.endpoints;
  if (main === undefined) throw new LockmasterError('CLIENT_SETUP_NO_TARGET', 'aucune cible de publication');
  if (target === undefined) return main;
  const requested = deps.endpoints.find((endpoint) => endpoint.name === target);
  if (requested === undefined) throw new LockmasterError('TARGET_NOT_FOUND', 'cible de publication inconnue');
  return requested;
}

export async function repositoryClientSetup(
  deps: ClientSetupDeps,
  request: ClientSetupRequest,
): Promise<RepositoryClientSetup> {
  const repository = findRepository(deps.db, request.repoName);
  if (repository === undefined) throw new LockmasterError('REPO_NOT_FOUND', 'dépôt inconnu');
  if (clientOfFormat(repository.format) !== request.client) {
    throw new LockmasterError(
      'CLIENT_SETUP_CLIENT_MISMATCH',
      `dépôt ${repository.name} au format ${repository.format} : client ${request.client} impossible`,
    );
  }
  const key = await activeKey(repository);
  const endpoint = chooseEndpoint(deps, request.target);
  const channels = listChannels(deps.db, repository.id).map((channel) => channel.name);
  // Dernier canal de la chaîne de promotion : celui des paquets promus, pas celui qui reçoit les uploads.
  const channel = request.channel ?? channels.at(-1) ?? '';
  const setup = buildClientSetup({
    repository: { ...repository, channels },
    channel,
    key,
    publicUrl: endpoint.publicUrl,
  });
  return { repo: repository.name, target: endpoint.name, ...setup };
}
