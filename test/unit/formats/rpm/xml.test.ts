import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { emptyElement, escapedXmlBytes, escapeXmlAttribute, escapeXmlText, textElement } from '#formats/rpm/xml.js';

// Échappement XML 1.0 des métadonnées RPM (docs/03 §3.3).

const ENTITIES: Record<string, string> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  '#9': '\t',
  '#10': '\n',
  '#13': '\r',
};
/** Relecture par un analyseur XML : seules les entités écrites par l'échappement existent. */
const unescapeXml = (text: string): string =>
  text.replace(/&([^;]*);/g, (_all, name: string) => ENTITIES[name] ?? `INCONNUE(${name})`);

/** Un caractère admis par la production Char de XML 1.0, d'après son numéro. */
function isXmlCharacter(character: string): boolean {
  const code = character.codePointAt(0) ?? 0;
  if (code < 0x20) return code === 0x09 || code === 0x0a || code === 0x0d;
  const isSurrogate = code >= 0xd800 && code <= 0xdfff;
  return !isSurrogate && code !== 0xfffe && code !== 0xffff;
}
const allowedOnly = (text: string): string => [...text].filter(isXmlCharacter).join('');

/** Chaînes UTF-16 quelconques, surrogats isolés compris, avec beaucoup de caractères à échapper. */
const MARKUP_CODES = [0x26, 0x3c, 0x3e, 0x22, 0x27, 0x09, 0x0a, 0x0d, 0x3b, 0xd83d, 0xde00, 0xfffe, 0xffff];
const anyText = fc
  .array(fc.oneof(fc.integer({ min: 0, max: 0xffff }), fc.constantFrom(...MARKUP_CODES)))
  .map((codes) => String.fromCharCode(...codes));

describe('échappement XML', () => {
  it('échappe le balisage et garde les caractères hors du plan de base', () => {
    expect(escapeXmlText('a & b < c > "d" \u{1f600}\n')).toBe('a &amp; b &lt; c &gt; "d" \u{1f600}\n');
    expect(escapeXmlAttribute('a & "b" \'c\'\t\n\r')).toBe('a &amp; &quot;b&quot; &apos;c&apos;&#9;&#10;&#13;');
  });

  it('retire les caractères interdits même échappés', () => {
    expect(escapeXmlText('a\u0000\u0007\u001f\ufffe\uffff\ud800b')).toBe('ab');
  });

  it('compte les octets du texte échappé sans le construire', async () => {
    await fc.assert(
      fc.property(anyText, (text) => {
        const allowed = allowedOnly(text);
        expect(escapedXmlBytes(allowed, 'text')).toBe(Buffer.byteLength(escapeXmlText(allowed)));
        expect(escapedXmlBytes(allowed, 'attribute')).toBe(Buffer.byteLength(escapeXmlAttribute(allowed)));
      }),
    );
  });

  it('arrête le compte dès que la borne est dépassée', () => {
    const value = '&'.repeat(100);
    expect(escapedXmlBytes(value, 'text', 500)).toBe(500);
    // Taille brute au-delà de la borne : rendue telle quelle, sans chercher ce qui s'échappe.
    expect(escapedXmlBytes(value, 'text', 99)).toBe(100);
    // 100 octets bruts, puis quatre de plus par `&` compté : arrêt au premier total supérieur à 121.
    expect(escapedXmlBytes(value, 'text', 121)).toBe(124);
  });

  it('écrit attributs et contenu, sans attribut absent', () => {
    expect(textElement('file', '/etc/a&b', { type: undefined })).toBe('<file>/etc/a&amp;b</file>');
    expect(textElement('url', '')).toBe('<url/>');
    expect(emptyElement('e', { a: 1, b: '<' })).toBe('<e a="1" b="&lt;"/>');
  });

  it('propriété : la relecture rend le texte, moins les caractères interdits, et aucun balisage ne passe', async () => {
    await fc.assert(
      fc.property(anyText, (text) => {
        expect(unescapeXml(escapeXmlText(text))).toBe(allowedOnly(text));
        expect(unescapeXml(escapeXmlAttribute(text))).toBe(allowedOnly(text));
        expect(escapeXmlText(text)).not.toMatch(/[<>\r]/);
        expect(escapeXmlAttribute(text)).not.toMatch(/[<>"'\t\n\r]/);
      }),
    );
  });
});
