import { fr } from '../i18n/fr.js';

interface SkeletonProps {
  /** Nombre de lignes attendues, pour réserver la place du contenu. */
  readonly lines: number;
}

/** Réservé à un chargement de plus d'une seconde (docs/12 §6). */
export function Skeleton({ lines }: SkeletonProps) {
  const placeholders = Array.from({ length: lines }, (_, index) => index);
  return (
    <div class="skeleton" role="status">
      <span class="visually-hidden">{fr.loading}</span>
      {placeholders.map((index) => (
        <div key={index} class="skeleton-line" aria-hidden="true" />
      ))}
    </div>
  );
}
