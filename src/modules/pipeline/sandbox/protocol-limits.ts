// Limites du protocole entre le fil principal et un worker d'analyse, partagées par les deux côtés :
// le worker les respecte, le fil principal les impose (un dépassement est une erreur de protocole).

/** Morceaux d'un flux interne envoyés sans attendre de crédit (fenêtre d'avance du worker). */
export const CHUNK_WINDOW = 4;

/** Taille maximale d'un morceau : la mémoire du fil principal reste bornée à CHUNK_WINDOW morceaux. */
export const MAX_CHUNK_BYTES = 1024 * 1024;
