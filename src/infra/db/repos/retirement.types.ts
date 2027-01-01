import type { RepoFormat } from '#domain/signing-key.js';
import type { GenerationState } from './publication.types.js';

// Types des lectures du retrait d'un paquet publié (docs/04 §5, ADR-0003). Le code est dans retirement.ts.

/** Canal d'un dépôt où un paquet est présent (channel_entry). */
export interface PackageChannel {
  channelId: string;
  channelName: string;
  repoName: string;
}

/** Génération d'un canal du dépôt qui publie un contenu donné, purgée ou non, avec son chemin publié. */
export interface ArtifactPublication extends PackageChannel {
  /** Format du dépôt : choisit le publieur qui situe la génération. */
  repoFormat: RepoFormat;
  number: number;
  generationState: GenerationState;
  /** Chemin relatif à public/. */
  path: string;
}
