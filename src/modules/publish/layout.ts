import { posix } from 'node:path';
import type { GenerationLink } from './publisher.types.js';

// Nommage commun aux arborescences publiées des trois formats (ADR-0003).

/** Numéro sur 6 chiffres, pour que l'ordre alphabétique des dossiers soit celui des générations. */
export function generationName(number: number): string {
  return String(number).padStart(6, '0');
}

/** Lien `path` vers `destination` (tous deux relatifs à public/), écrit relativement au dossier du lien. */
export function linkTo(path: string, destination: string): GenerationLink {
  return { path, target: posix.relative(posix.dirname(path), destination) };
}
