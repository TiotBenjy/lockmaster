// Recherche d'une clé privée dans les octets bruts d'une réponse du signataire (SEC-07, ADR-0009).

/** Lignes du corps d'une clé privée (base64), pour les chercher dans une réponse brute. */
export const secretLines = (privateKey: string) => privateKey.split('\n').filter((line) => line.length >= 40);

const BASE64_LINE = /^[A-Za-z0-9+/]+={0,2}$/;

/** Octets d'une clé en armure OpenPGP ou en PEM : corps base64, sans en-têtes ni somme de contrôle. */
export const keyBytes = (armored: string) =>
  Buffer.from(
    armored
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => BASE64_LINE.test(line))
      .join(''),
    'base64',
  );

/** Chaînes base64 canoniques d'une réponse décodée, décodées en octets (ex. signature APK). */
const base64Values = (value: unknown): Buffer[] => {
  if (typeof value === 'string') {
    const bytes = Buffer.from(value, 'base64');
    return value.length >= 4 && bytes.toString('base64') === value ? [bytes] : [];
  }
  if (typeof value === 'object' && value !== null) return Object.values(value).flatMap(base64Values);
  return [];
};

const FRAGMENT_BYTES = 24;

/**
 * Détecteur de fuite sur les octets bruts d'une trame de réponse (préfixe de longueur compris) :
 * en-tête `PRIVATE KEY`, lignes d'armure du secret, et tout fragment de 24 octets de la clé privée absent
 * des clés publiques, qu'il soit réencodé en base64 (quel que soit l'alignement ou le découpage en
 * lignes : l'encodage isolé de chaque fenêtre couvre les trois alignements) ou présent en binaire dans
 * une valeur base64 de la réponse. Rend la liste des fuites constatées (vide si aucune).
 */
export function leakScanner(privateKeys: string[], publicKeys: string[]): (raw: Buffer) => string[] {
  const publics = publicKeys.map(keyBytes);
  const fragments = privateKeys.map((privateKey) => {
    const secret = keyBytes(privateKey);
    const windows: Buffer[] = [];
    for (let offset = 0; offset + FRAGMENT_BYTES <= secret.length; offset++) {
      const window = secret.subarray(offset, offset + FRAGMENT_BYTES);
      if (!publics.some((key) => key.includes(window))) windows.push(window);
    }
    return { lines: secretLines(privateKey), windows };
  });
  return (raw) => {
    const text = raw.toString('utf8');
    const compact = text.replace(/\\[nr]|\s/g, '');
    const decoded = base64Values(JSON.parse(raw.subarray(4).toString('utf8')));
    const leaks = new Set<string>();
    if (/PRIVATE KEY/.test(text)) leaks.add('en-tête PRIVATE KEY');
    for (const [index, { lines, windows }] of fragments.entries()) {
      if (lines.some((line) => raw.includes(line))) leaks.add(`clé ${index} : ligne d'armure`);
      if (windows.some((window) => compact.includes(window.toString('base64')))) leaks.add(`clé ${index} : base64`);
      if (windows.some((window) => decoded.some((bytes) => bytes.includes(window)))) {
        leaks.add(`clé ${index} : binaire`);
      }
    }
    return [...leaks];
  };
}
