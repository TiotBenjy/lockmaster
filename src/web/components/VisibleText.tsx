// Tout ce qui change l'ordre d'affichage ou ne se voit pas : contrôles, formats (dont les marques
// bidirectionnelles), caractères ignorables par défaut, séparateurs et espaces autres que l'espace ordinaire,
// braille vide. Le saut de ligne et la tabulation restent tels quels.
const HIDDEN_CHARACTER = /(?![\n\t ])([\p{Cc}\p{Cf}\p{Cs}\p{Default_Ignorable_Code_Point}\p{Zl}\p{Zp}\p{Zs}\u2800])/u;

function codePointLabel(character: string): string {
  const code = character.codePointAt(0) ?? 0;
  return `[U+${code.toString(16).toUpperCase().padStart(4, '0')}]`;
}

interface VisibleTextProps {
  readonly text: string;
}

/**
 * Texte non fiable (script de paquet) où un caractère invisible ou bidirectionnel est remplacé par son code :
 * sinon le relecteur lirait autre chose que ce qui sera exécuté.
 */
export function VisibleText({ text }: VisibleTextProps) {
  // Avec un groupe capturant, split alterne texte ordinaire (rang pair) et caractère caché (rang impair).
  const parts = text.split(HIDDEN_CHARACTER);
  return (
    <>
      {parts.map((part, index) => {
        const isHidden = index % 2 === 1;
        if (!isHidden) return part;
        return (
          <span key={index} class="hidden-character">
            {codePointLabel(part)}
          </span>
        );
      })}
    </>
  );
}
