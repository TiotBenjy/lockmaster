import { posix } from 'node:path';
import type { GenerationLink } from './publisher.types.js';

// Nommage commun aux arborescences publiées des trois formats (ADR-0003).

/**
 * Racines de public/ que nginx sert (deploy/nginx/lockmaster-repo.conf). La vérification d'une cible les
 * parcourt toutes, même celles où rien n'a encore été publié : un lien posé par un tiers y serait servi.
 */
export const SERVED_ROOTS: readonly string[] = ['apt', 'rpm', 'apk', 'snapshots', 'keys'];

/** Numéro sur 6 chiffres, pour que l'ordre alphabétique des dossiers soit celui des générations. */
export function generationName(number: number): string {
  return String(number).padStart(6, '0');
}

/** Lien `path` vers `destination` (tous deux relatifs à public/), écrit relativement au dossier du lien. */
export function linkTo(path: string, destination: string): GenerationLink {
  return { path, target: posix.relative(posix.dirname(path), destination) };
}
