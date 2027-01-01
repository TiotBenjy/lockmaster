// Tout ce qui change l'ordre d'affichage ou ne se voit pas : contrôles, formats (dont les marques
// bidirectionnelles), caractères ignorables par défaut, séparateurs et espaces autres que l'espace ordinaire,
// braille vide, note de musique vide (U+1D159), remplissage khitan (U+16FE4). S'y ajoutent les marques
// combinantes qui barrent ou entourent le caractère précédent (U+0334 à U+0338, U+20D0 à U+20FF) et le
// rendent méconnaissable. Le saut de ligne et la tabulation restent tels quels.
const HIDDEN_CHARACTER =
  /(?![\n\t ])([\p{Cc}\p{Cf}\p{Cs}\p{Default_Ignorable_Code_Point}\p{Zl}\p{Zp}\p{Zs}\u2800\u{1d159}\u{16fe4}]|[\u0334-\u0338]|[\u20d0-\u20ff])/u;

function codePointLabel(character: string): string {
  const code = character.codePointAt(0) ?? 0;
  return `[U+${code.toString(16).toUpperCase().padStart(4, '0')}]`;
}

interface VisibleTextProps {
  readonly text: string;
}

/**
 * Texte non fiable (script de paquet), affiché dans l'ordre où il sera exécuté : un caractère invisible ou
 * bidirectionnel est remplacé par son code, et la classe `visible-text` empêche les lettres hébraïques ou
 * arabes de déplacer leurs voisins.
 */
export function VisibleText({ text }: VisibleTextProps) {
  // Avec un groupe capturant, split alterne texte ordinaire (rang pair) et caractère caché (rang impair).
  const parts = text.split(HIDDEN_CHARACTER);
  return (
    <span class="visible-text">
      {parts.map((part, index) => {
        const isHidden = index % 2 === 1;
        if (!isHidden) return part;
        return (
          <span key={index} class="hidden-character">
            {codePointLabel(part)}
          </span>
        );
      })}
    </span>
  );
}
