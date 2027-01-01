// Noms de groupe : une seule écriture par nom, lisible sans ambiguïté par celui qui approuve une demande. Les noms de
// compte n'en ont pas besoin : ils n'admettent que l'ASCII (username.ts).

const GROUP_NAME = /^[\p{L}0-9][\p{L}0-9 ._-]{0,63}$/u;
/** Certaines lettres ne s'affichent pas, comme le remplissage hangul U+3164 : deux noms paraîtraient identiques. */
const INVISIBLE = /\p{Default_Ignorable_Code_Point}/u;

/** Un nom tient dans une seule de ces écritures : « admins » avec un a cyrillique en mêle deux. */
const WRITING_SYSTEMS: readonly RegExp[] = [
  /^\p{Script=Latin}*$/u,
  /^\p{Script=Greek}*$/u,
  /^\p{Script=Cyrillic}*$/u,
  /^\p{Script=Arabic}*$/u,
  /^\p{Script=Hebrew}*$/u,
  // Le japonais mêle kanji et kana, le coréen hangul et hanja.
  /^[\p{scx=Han}\p{scx=Hiragana}\p{scx=Katakana}]*$/u,
  /^[\p{scx=Han}\p{scx=Hangul}]*$/u,
];

/** Nom à enregistrer (NFKC, espaces rognés et réduits) ; null s'il n'est pas conforme. */
export function normalizeGroupName(text: string): string | null {
  const name = text.normalize('NFKC').replace(/ +/g, ' ').trim();
  if (INVISIBLE.test(name) || !GROUP_NAME.test(name)) return null;
  const letters = name.replace(/[^\p{L}]/gu, '');
  return WRITING_SYSTEMS.some((system) => system.test(letters)) ? name : null;
}

/** Forme comparée au nom réservé : casse et séparateurs ignorés. */
export function groupNameKey(name: string): string {
  return name
    .normalize('NFKC')
    .toLowerCase()
    .replace(/[ ._-]/g, '');
}
