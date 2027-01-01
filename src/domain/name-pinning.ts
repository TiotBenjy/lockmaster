import { LockmasterError } from './errors.js';
import type { DnfPinning } from './name-pinning.types.js';
import { nameAllowed } from './signing-key.js';

// Épinglage d'un dépôt à ses noms dans les configurations apt et dnf (SEC-02). Un motif exprime ce qu'admet
// nameAllowed ; chaque client le lit à sa façon, et une lecture plus large laisserait le dépôt remplacer un
// paquet de la distribution : refus plutôt qu'une configuration non épinglée.

/** Motif fait seulement d'étoiles : il couvre tous les noms, donc n'épingle rien. */
const MATCH_ALL = /^\*+$/;
/** Forme acceptée pour dnf : un nom exact, ou un début de nom suivi d'une seule étoile finale. */
const LITERAL_THEN_STAR = /^([^*]+)\*?$/;
/** Architectures rpm : dnf lit `openssl.x86_64` comme le paquet openssl. */
const RPM_ARCHES = [
  ...['noarch', 'src', 'nosrc', 'x86_64', 'x86_64_v2', 'x86_64_v3', 'x86_64_v4', 'i386', 'i486', 'i586', 'i686'],
  ...['aarch64', 'armv5tel', 'armv6l', 'armv6hl', 'armv7l', 'armv7hl', 'armv7hnl', 'armv8l', 'armv8hl'],
  ...['ppc64', 'ppc64le', 's390', 's390x', 'riscv64', 'loongarch64'],
];

/** Débuts de noms partagés par de nombreux paquets de toute distribution. */
const GENERIC_PREFIXES: ReadonlySet<string> = new Set([
  ...['lib', 'libs', 'python', 'python2', 'python3', 'perl', 'ruby', 'rubygem', 'php', 'java', 'golang', 'rust'],
  ...['node', 'nodejs', 'kernel', 'linux', 'systemd', 'openssl', 'glibc', 'fonts', 'texlive'],
]);
const SHORT_PREFIX_LENGTH = 3;

const notPinned = (reason: string) =>
  new LockmasterError('CLIENT_SETUP_NOT_PINNED', `configuration client non épinglée (SEC-02) : ${reason}`);

/**
 * Motifs du champ `Package` des préférences apt, qui ne les compare qu'au nom du paquet. Un champ vide ferait
 * échouer la lecture du fichier.
 */
export function aptPinnedNames(allowedNames: readonly string[]): readonly string[] {
  if (allowedNames.length === 0) throw notPinned('aucun motif de nom');
  if (allowedNames.some((pattern) => MATCH_ALL.test(pattern))) throw notPinned('un motif couvre tous les noms');
  return allowedNames;
}

/** Débuts de `literal` coupés avant un tiret ou un point : `acme-web-` donne `acme` et `acme-web`. */
function shortenedNames(literal: string): string[] {
  const names: string[] = [];
  for (let index = 1; index < literal.length; index++) {
    if (literal[index] === '-' || literal[index] === '.') names.push(literal.slice(0, index));
  }
  return names;
}

/**
 * Vrai si dnf peut lire la fin du motif comme une architecture, entière (`openssl.x86_64`, `acme.src-*`) ou
 * commencée (`acme.n*`). Il essaie cette lecture avant le nom et s'arrête à la première qui trouve un paquet :
 * avec un paquet acme en noarch, `acme.n*` montrerait acme et cacherait acme.net.
 */
function endsLikeArch(literal: string, hasStar: boolean): boolean {
  const namesArch = RPM_ARCHES.some((arch) => literal.endsWith(`.${arch}`) || literal.includes(`.${arch}-`));
  if (namesArch || !hasStar) return namesArch;
  const lastDot = literal.lastIndexOf('.');
  if (lastDot === -1) return false;
  const tail = literal.slice(lastDot + 1);
  return RPM_ARCHES.some((arch) => arch.startsWith(tail));
}

/**
 * Exclure `acme-17` cacherait la version 17 du paquet acme. Si acme est admis, ses mises à jour disparaîtraient
 * sans message : un refus visible vaut mieux.
 */
function assertHidesNoAllowedName(excluded: string, allowedNames: readonly string[]): void {
  const hidden = shortenedNames(excluded).find((name) => nameAllowed(name, allowedNames));
  if (hidden === undefined) return;
  throw notPinned(`exclure ${excluded} cacherait des versions de ${hidden} dans dnf ; ajouter ${excluded} aux motifs`);
}

/**
 * Filtres d'un dépôt dnf. dnf 4 compare `includepkgs` au nom, mais aussi à `nom.arch`, `nom-version` et
 * `nom-version-release.arch` (dnf/base.py `_setup_excludes_includes`, Subject.get_best_query avec with_nevra ;
 * constaté sur dnf 4.14 et 4.20) : `acme-*` montre aussi le paquet `acme`, `*.*` montre tout.
 *
 * Avec un motif de la forme `début` ou `début*`, un nom visible sans être admis est forcément plus court que
 * `début`, et la suite de `début` commence par le tiret de la version ou le point de l'architecture. Ces noms
 * sont donc en nombre fini : `excludepkgs`, qui l'emporte sur `includepkgs` et ne vaut que pour ce dépôt, les
 * retire, sauf si l'un d'eux cachait un paquet admis (refus). Les motifs d'une autre forme sont refusés, et un `includepkgs` vide aussi : il ne filtre rien.
 */
export function dnfPinning(allowedNames: readonly string[]): DnfPinning {
  if (allowedNames.length === 0) throw notPinned('aucun motif de nom');
  const exclude = new Set<string>();
  for (const pattern of allowedNames) {
    const literal = LITERAL_THEN_STAR.exec(pattern)?.[1];
    if (literal === undefined) throw notPinned(`dnf exige un nom ou un début de nom suivi de * (${pattern})`);
    if (endsLikeArch(literal, literal !== pattern)) throw notPinned(`dnf lirait une architecture dans ${pattern}`);
    for (const name of shortenedNames(literal)) {
      if (!nameAllowed(name, allowedNames)) exclude.add(name);
    }
  }
  for (const name of exclude) assertHidesNoAllowedName(name, allowedNames);
  return { include: allowedNames, exclude: [...exclude].sort() };
}

/** Motif valide mais large : début court ou générique, qui admet sans doute des paquets de la distribution. */
export function isBroadPattern(pattern: string): boolean {
  const star = pattern.indexOf('*');
  if (star === -1) return false;
  const prefix = pattern
    .slice(0, star)
    .replace(/[-._+]+$/, '')
    .toLowerCase();
  return prefix.length <= SHORT_PREFIX_LENGTH || GENERIC_PREFIXES.has(prefix);
}
