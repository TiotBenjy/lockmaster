/**
 * Réglages de htmx, lus dans `<meta name="htmx-config">` (SEC-12). Le fichier vendorisé sait évaluer du code,
 * toujours derrière `allowEval` : ces fonctions sont éteintes ici et la CSP les bloquerait de toute façon
 * (liste dans docs/07 §Réactivité locale).
 */
export const HTMX_CONFIG = {
  /** Aucune page gardée dans le stockage du navigateur. */
  historyCacheSize: 0,
  allowEval: false,
  allowScriptTags: false,
  selfRequestsOnly: true,
  /** htmx insérerait une balise de style, refusée par la CSP : les règles sont dans app.css (ADR-0004). */
  includeIndicatorStyles: false,
  /** Un retour en arrière redemande la page entière : il ne doit pas passer pour une demande de fragment. */
  historyRestoreAsHxRequest: false,
} as const;
