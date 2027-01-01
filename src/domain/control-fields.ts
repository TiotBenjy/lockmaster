// Champs de contrôle Debian lus par la politique. dpkg lit les noms de champ sans tenir compte de la casse
// (deb-control(5)) : `ESSENTIAL: yes` rend un paquet aussi essentiel que `Essential: yes`. Lire un champ avec
// sa seule casse usuelle laisserait un paquet échapper aux règles d'intégrité (SEC-02).

const YES = /^yes$/i;

/** Valeur d'un champ du paragraphe de contrôle, nom comparé sans casse ; undefined s'il est absent. */
export function controlValue(control: Readonly<Record<string, string>>, name: string): string | undefined {
  const wanted = name.toLowerCase();
  for (const [field, value] of Object.entries(control)) {
    if (field.toLowerCase() === wanted) return value;
  }
  return undefined;
}

/** `Essential: yes` ou `Protected: yes` : dpkg refuse ensuite de retirer le paquet (docs/09 M4). */
export function declaresEssential(control: Readonly<Record<string, string>>): boolean {
  return YES.test(controlValue(control, 'Essential') ?? '') || YES.test(controlValue(control, 'Protected') ?? '');
}
