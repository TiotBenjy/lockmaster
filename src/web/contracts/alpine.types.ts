/**
 * Noms des composants Alpine (ADR-0011) : `x-data` n'accepte que ceux-là (src/web/jsx-alpine.d.ts) et
 * src/web/client/registry.ts doit fournir une fabrique pour chacun.
 */
export type AlpineComponentName =
  'confirmDialog' | 'copyButton' | 'flashQueue' | 'formValidation' | 'navDisclosure' | 'themeToggle';
