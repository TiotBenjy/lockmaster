import type { Db } from '#db/connection.js';
import { keptGenerations, lastGenerationNumber, publishableIdentities } from '#db/repos/publication.js';
import { LockmasterError } from '#domain/errors.js';
import type { GenerationPackageEntry } from './publisher.types.js';

// Gardes de la publication contre un retrait concurrent (docs/04 §5, ADR-0003). Le retrait tourne dans la
// transaction synchrone de son appelant, sans prendre les verrous de publication : une publication en vol
// relit donc la base aux points où elle engage un contenu (enregistrement de la génération, envoi, chaque
// bascule). Un retrait qui tombe entre deux bascules de la même génération (une cible déjà basculée, ou
// un lien déjà basculé d'une génération qui en a plusieurs) est couvert par le job `publish.retire`, qui
// supprime le fichier sous le verrou de chaque cible, et par la publication mise en file par le retrait,
// qui remplace la génération purgée.

/**
 * Dans la transaction qui enregistre une génération : chaque fichier de paquet doit encore appartenir à un
 * paquet `approved` du canal. Sinon PUBLISH_CONTENT_CHANGED : rien n'est enregistré, et la publication mise
 * en file par le retrait reconstruira le canal. Les métadonnées ne sont pas chargées : des centaines de Mo pour un
 * grand canal, lues en tenant la base et le fil principal.
 */
export function assertEntriesStillPublishable(
  db: Db,
  channelId: string,
  entries: readonly Pick<GenerationPackageEntry, 'artifact'>[],
): void {
  const publishable = new Set(publishableIdentities(db, channelId).map((pkg) => pkg.sha256));
  for (const entry of entries) {
    if (!publishable.has(entry.artifact)) {
      throw new LockmasterError('PUBLISH_CONTENT_CHANGED', 'un paquet de la génération a été retiré entre-temps');
    }
  }
}

/** À appeler avant d'envoyer une génération et avant chaque bascule : jamais vers une génération purgée. */
export function assertGenerationNotPurged(db: Db, channelId: string, number: number): void {
  const isKept = keptGenerations(db, channelId).some((generation) => generation.number === number);
  if (!isKept) {
    throw new LockmasterError('PUBLISH_GENERATION_PURGED', `génération ${number} purgée (paquet retiré)`);
  }
}

/**
 * Une resynchronisation ne renvoie que la dernière génération construite du canal : si elle a été purgée
 * (retrait), renvoyer la précédente serait un rollback silencieux (SEC-18). PUBLISH_GENERATION_STALE fait
 * mettre en file une nouvelle publication.
 */
export function assertLatestGeneration(db: Db, channelId: string, number: number): void {
  if (lastGenerationNumber(db, channelId) !== number) {
    throw new LockmasterError('PUBLISH_GENERATION_STALE', `génération ${number} antérieure à la dernière construite`);
  }
}
