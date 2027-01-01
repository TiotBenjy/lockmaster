// Types de l'état d'un compte au regard de ses rôles. Le code est dans account-standing.ts.

export interface StandingAccount {
  id: string;
  authSource: 'local' | 'directory';
  totpEnabled: boolean;
}

export interface AccountStanding {
  /** Second facteur obligatoire (ADR-0010 §5). */
  mfaRequired: boolean;
  /** Compte local membre d'un groupe à rôle admin ou maintainer : connexion signalée (ADR-0010 §4). */
  emergencyAccess: boolean;
}
