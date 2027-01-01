// Types du contrôle d'indépendance d'un décideur. Le code est dans decision-independence.ts.

export interface DecisionParties {
  deciderId: string;
  /** Compte qui a déposé le paquet, ou demandé ce qui est à décider. */
  authorId: string;
}

export type DecisionIndependence =
  | 'allowed'
  /** Décideur créé ou élevé depuis moins de 24 heures (SEC-08). */
  | 'recently_elevated'
  /** Le décideur est l'auteur, a créé son compte ou en a posé le mot de passe ou l'adresse, sans levée de l'hôte. */
  | 'author_controlled'
  /** L'un des deux comptes n'existe pas, ou le décideur est désactivé. */
  | 'unknown_account';
