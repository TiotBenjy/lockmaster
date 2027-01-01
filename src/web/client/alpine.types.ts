/** Propriétés qu'Alpine ajoute à `this` dans un composant. */
export interface AlpineMagics {
  /** Élément qui porte l'attribut en cours d'évaluation ; dans `init()`, la racine du composant. */
  readonly $el: HTMLElement;
  /** Élément qui porte `x-data`. */
  readonly $root: HTMLElement;
  /** Éléments marqués `x-ref` ; vides dans `init()`, appelé avant la lecture des enfants. */
  readonly $refs: Readonly<Record<string, HTMLElement | undefined>>;
}

/** État et méthodes d'un composant, dont les méthodes voient aussi les propriétés d'Alpine par `this`. */
export type AlpineComponent<State> = State & ThisType<State & AlpineMagics>;
