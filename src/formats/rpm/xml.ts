// Écriture XML 1.0 pour les métadonnées RPM (https://www.w3.org/TR/xml/, §2.2 Char, §2.4, §3.3.3) : les
// caractères hors de la production Char sont interdits même échappés, et rendraient le document entier
// illisible ; ils sont retirés (docs/03 §3.3).

/** Tout ce que Char n'admet pas : contrôles C0 sauf tabulation et sauts de ligne, surrogats isolés, U+FFFE, U+FFFF. */
const INVALID_CHARACTERS = /[^\t\n\r\u0020-\ud7ff\ue000-\ufffd\u{10000}-\u{10ffff}]/gu;

const ENTITIES: Readonly<Record<string, string>> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&apos;',
  '\t': '&#9;',
  '\n': '&#10;',
  '\r': '&#13;',
};

export function removeInvalidXmlCharacters(value: string): string {
  return value.replace(INVALID_CHARACTERS, '');
}

/** Contenu d'un élément. Un retour chariot nu serait relu comme un saut de ligne (§2.11) : il est échappé. */
export function escapeXmlText(value: string): string {
  return removeInvalidXmlCharacters(value).replace(/[&<>\r]/g, (character) => ENTITIES[character] ?? '');
}

/** Valeur d'attribut entre guillemets. Tabulation et sauts de ligne nus seraient relus comme des espaces. */
export function escapeXmlAttribute(value: string): string {
  return removeInvalidXmlCharacters(value).replace(/[&<>"'\t\n\r]/g, (character) => ENTITIES[character] ?? '');
}

/**
 * Octets d'une valeur une fois échappée, calculés sans construire le texte : une limite sur la taille de
 * l'index se vérifie avant de dépenser la mémoire. Au-delà de `maxBytes`, le compte s'arrête : il rend alors
 * un nombre supérieur à la borne, pas la taille exacte, pour que refuser un gros paquet coûte peu.
 */
export function escapedXmlBytes(value: string, context: 'text' | 'attribute', maxBytes = Infinity): number {
  const escaped = context === 'text' ? /[&<>\r]/g : /[&<>"'\t\n\r]/g;
  let bytes = Buffer.byteLength(value);
  if (bytes > maxBytes) return bytes;
  for (const [character] of value.matchAll(escaped)) {
    bytes += (ENTITIES[character] ?? character).length - 1;
    if (bytes > maxBytes) return bytes;
  }
  return bytes;
}

/** Attributs dans l'ordre donné, précédés d'une espace ; une valeur `undefined` n'est pas écrite. */
function attributeList(attributes: Readonly<Record<string, string | number | undefined>>): string {
  let text = '';
  for (const [name, value] of Object.entries(attributes)) {
    if (value !== undefined) text += ` ${name}="${escapeXmlAttribute(String(value))}"`;
  }
  return text;
}

/** Élément sans contenu. Les noms d'éléments et d'attributs sont des constantes du code, jamais une donnée. */
export function emptyElement(
  name: string,
  attributes: Readonly<Record<string, string | number | undefined>> = {},
): string {
  return `<${name}${attributeList(attributes)}/>`;
}

export function textElement(
  name: string,
  text: string,
  attributes: Readonly<Record<string, string | number | undefined>> = {},
): string {
  if (text === '') return emptyElement(name, attributes);
  return `<${name}${attributeList(attributes)}>${escapeXmlText(text)}</${name}>`;
}
