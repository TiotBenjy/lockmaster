// Lecteur XML strict pour relire en test les documents écrits par src/formats/rpm/repodata.ts : toute
// construction autre que prologue, éléments, attributs entre guillemets, texte et entités usuelles est une
// erreur. Il n'est pas tolérant exprès : un balisage injecté par une donnée doit faire échouer le test.

export interface XmlElement {
  readonly name: string;
  readonly attributes: Readonly<Record<string, string>>;
  readonly text: string;
  readonly children: readonly XmlElement[];
}

const PROLOGUE = '<?xml version="1.0" encoding="UTF-8"?>\n';
const NAMED: Readonly<Record<string, string>> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
/** Caractères de contrôle interdits même échappés, et non-caractères (XML 1.0 §2.2). */
const FORBIDDEN = /[^\t\n\r\u0020-\ud7ff\ue000-\ufffd\u{10000}-\u{10ffff}]/u;

function decodeEntities(text: string): string {
  return text.replace(/&([^;]*);?/g, (all, name: string) => {
    const value = name.startsWith('#') ? String.fromCodePoint(Number(name.slice(1))) : NAMED[name];
    if (value === undefined || !all.endsWith(';')) throw new Error(`entité inconnue : ${all}`);
    return value;
  });
}

function readAttributes(text: string): Record<string, string> {
  const attributes: Record<string, string> = {};
  const rest = text.replace(/\s([\w:-]+)="([^"<]*)"/g, (_all, name: string, value: string) => {
    if (name in attributes) throw new Error(`attribut en double : ${name}`);
    attributes[name] = decodeEntities(value);
    return '';
  });
  if (rest.trim() !== '') throw new Error(`attributs illisibles : ${rest}`);
  return attributes;
}

/** Élément racine du document ; lève une erreur pour tout document mal formé. */
export function readXml(document: string): XmlElement {
  if (!document.startsWith(PROLOGUE)) throw new Error('prologue absent');
  if (FORBIDDEN.test(document)) throw new Error('caractère interdit en XML');
  interface Open {
    name: string;
    attributes: Record<string, string>;
    text: string;
    children: XmlElement[];
  }
  const top: Open = { name: '', attributes: {}, text: '', children: [] };
  const stack = [top];
  const token = /<(\/?)([\w:-]+)((?:\s[\w:-]+="[^"<]*")*)\s*(\/?)>|([^<]+)|(<)/g;
  for (const [all, closing, name = '', attributes = '', selfClosing, text, stray] of document
    .slice(PROLOGUE.length)
    .matchAll(token)) {
    const current = stack.at(-1) ?? top;
    if (stray !== undefined) throw new Error('balise illisible');
    if (text !== undefined) {
      current.text += decodeEntities(text);
    } else if (closing === '/') {
      if (current.name !== name || stack.length === 1) throw new Error(`fermeture inattendue : ${all}`);
      stack.pop();
    } else {
      const element: Open = { name, attributes: readAttributes(attributes), text: '', children: [] };
      current.children.push(element);
      if (selfClosing !== '/') stack.push(element);
    }
  }
  const [root] = top.children;
  if (stack.length !== 1 || root === undefined || top.children.length !== 1) throw new Error('document incomplet');
  return root;
}

export const childrenNamed = (element: XmlElement | undefined, name: string): XmlElement[] =>
  (element?.children ?? []).filter((child) => child.name === name);

export const childNamed = (element: XmlElement | undefined, name: string): XmlElement | undefined =>
  childrenNamed(element, name)[0];
