declare const validated: unique symbol;

/** Chemin de l'application, contrôlé par `parseInternalPath` ou `internalPath` ; une chaîne n'y est pas admise. */
export type InternalPath = string & { readonly [validated]: 'internal-path' };
