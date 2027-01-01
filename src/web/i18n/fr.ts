// Chaînes de l'interface (docs/12 §11). Une espace insécable s'écrit `\u00a0`, avant `: ; ! ?` et entre un
// nombre et son unité, ici seulement. Une autre langue serait un objet de même forme.

export const fr = {
  layout: {
    skipLink: 'Aller au contenu',
    menu: 'Menu',
    account: 'Mon compte',
  },
  nav: {
    label: 'Navigation principale',
    administration: 'Administration',
    dashboard: 'Tableau de bord',
    review: 'File de revue',
    vulnerabilities: 'Vulnérabilités',
    promotions: 'Promotions',
    sources: 'Sources amont',
    stats: 'Statistiques',
    repositories: 'Dépôts',
    users: 'Comptes',
    groups: 'Groupes',
    directory: 'Annuaire',
    audit: "Journal d'audit",
    health: 'Santé',
    settings: 'Réglages',
  },
  theme: {
    legend: 'Thème',
    light: 'Clair',
    dark: 'Sombre',
    system: 'Système',
  },
  packageState: {
    received: 'Reçu',
    validating: 'Validation en cours',
    scanning: 'Analyse en cours',
    pending_review: 'En revue',
    approved: 'Approuvé',
    published: 'Publié',
    rejected: 'Rejeté',
    error: 'Erreur',
    deleted: 'Supprimé',
  },
  severity: {
    critical: 'Critique',
    high: 'Haute',
    medium: 'Moyenne',
    low: 'Basse',
    negligible: 'Négligeable',
    unknown: 'Inconnue',
  },
  time: {
    unknown: 'Date inconnue',
  },
  flash: {
    dismiss: 'Fermer le message',
  },
  pager: {
    previous: 'Précédent',
    next: 'Suivant',
  },
  copy: {
    action: 'Copier',
    done: 'Copié',
    failed: 'Copie impossible\u00a0: le texte est sélectionné, copiez-le avec le clavier.',
  },
  secret: {
    warning: 'Ce secret ne sera plus affiché. Enregistrez-le maintenant dans un gestionnaire de secrets.',
    acknowledge: "J'ai enregistré ce secret",
    done: 'Terminer',
  },
  form: {
    required: '(obligatoire)',
    errorTitle: 'Corrigez les erreurs suivantes',
    missing: 'Renseignez ce champ.',
    invalid: "Le format de ce champ n'est pas valide.",
  },
  confirm: {
    cancel: 'Annuler',
    nameLabel: 'Saisissez le nom exact pour confirmer',
  },
  loading: 'Chargement en cours',
} as const;
