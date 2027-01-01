import { isIP, isIPv4 } from 'node:net';

// Adresse d'un client : limites par client (src/http/) et adresse enregistrée dans l'audit et les sessions.

const MAPPED_IPV4 = /^::ffff:([0-9.]+)$/i;
const IPV6_GROUPS = 8;
const IPV6_NETWORK_GROUPS = 4;

/** Adresse sans zone (`%eth0`), une IPv4 mappée en IPv6 ramenée à sa forme IPv4. */
export function plainAddress(address: string): string {
  const withoutZone = address.split('%')[0] ?? address;
  return MAPPED_IPV4.exec(withoutZone)?.[1] ?? withoutZone;
}

/** Préfixe /64 d'une IPv6 : les quatre premiers groupes, `::` développé. */
function ipv6Network(address: string): string {
  const [head = '', tail] = address.split('::');
  const groups = head === '' ? [] : head.split(':');
  if (tail !== undefined) {
    const tailGroups = tail === '' ? [] : tail.split(':');
    const omitted = IPV6_GROUPS - groups.length - tailGroups.length;
    groups.push(...Array<string>(omitted).fill('0'), ...tailGroups);
  }
  return `${groups.slice(0, IPV6_NETWORK_GROUPS).join(':')}::/64`;
}

/** Client d'une adresse : l'IPv4, ou le /64 d'une IPv6 (un seul poste peut en prendre toutes les adresses). */
export function clientOf(address: string): string {
  return isIPv4(address) ? address : ipv6Network(address);
}

/**
 * Adresse à enregistrer, ou null si le texte n'en est pas une : derrière un proxy mal réglé, elle vient d'un
 * en-tête que le client choisit, et l'audit refuse tout texte qui n'a pas la forme d'une adresse.
 */
export function recordedAddress(address: string | null): string | null {
  if (address === null) return null;
  const plain = plainAddress(address);
  return isIP(plain) === 0 ? null : plain;
}
