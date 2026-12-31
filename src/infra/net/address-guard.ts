import { BlockList, isIP } from 'node:net';

// Garde SSRF (docs/02 A11, SEC-13) : seules les adresses unicast publiques sont joignables. La liste couvre
// les plages réservées de l'IANA (RFC 6890 et suivantes), dont celles qui embarquent une adresse IPv4
// (IPv4 mappée ou compatible, NAT64, 6to4, Teredo) : elles sont refusées en bloc plutôt que décodées.

const FORBIDDEN_IPV4: ReadonlyArray<readonly [string, number]> = [
  ['0.0.0.0', 8], // « ce réseau »
  ['10.0.0.0', 8], // privé
  ['100.64.0.0', 10], // NAT de l'opérateur
  ['127.0.0.0', 8], // boucle locale
  ['169.254.0.0', 16], // lien local, métadonnées cloud (169.254.169.254)
  ['172.16.0.0', 12], // privé
  ['192.0.0.0', 24], // affectations de protocole
  ['192.0.2.0', 24], // documentation
  ['192.88.99.0', 24], // relais 6to4
  ['192.168.0.0', 16], // privé
  ['198.18.0.0', 15], // bancs de mesure
  ['198.51.100.0', 24], // documentation
  ['203.0.113.0', 24], // documentation
  ['224.0.0.0', 4], // multidiffusion
  ['240.0.0.0', 4], // réservé, diffusion
];

const FORBIDDEN_IPV6: ReadonlyArray<readonly [string, number]> = [
  ['::', 96], // non spécifiée, boucle locale, IPv4 compatible
  ['::ffff:0:0', 96], // IPv4 mappée
  ['64:ff9b::', 96], // NAT64
  ['64:ff9b:1::', 48], // NAT64 local
  ['100::', 64], // poubelle
  ['2001::', 23], // affectations de protocole, dont Teredo
  ['2001:db8::', 32], // documentation
  ['2002::', 16], // 6to4
  ['3fff::', 20], // documentation (RFC 9637)
  ['fc00::', 7], // adresses locales uniques
  ['fe80::', 10], // lien local
  ['fec0::', 10], // site local (obsolète)
  ['ff00::', 8], // multidiffusion
];

// Deux listes : une BlockList confronte aussi une IPv4 à ses règles IPv6 sous la forme mappée
// `::ffff:a.b.c.d`, que la règle `::ffff:0:0/96` refuserait en entier.
const forbiddenIpv4 = new BlockList();
for (const [network, prefix] of FORBIDDEN_IPV4) forbiddenIpv4.addSubnet(network, prefix, 'ipv4');
const forbiddenIpv6 = new BlockList();
for (const [network, prefix] of FORBIDDEN_IPV6) forbiddenIpv6.addSubnet(network, prefix, 'ipv6');
// En IPv6, seul l'espace unicast global 2000::/3 est attribué à Internet : tout le reste (SIIT
// ::ffff:0:0:0/96, 5f00::/16 de SRv6, plages réservées par l'IANA) est refusé sans liste à tenir à jour.
const globalUnicastIpv6 = new BlockList();
globalUnicastIpv6.addSubnet('2000::', 3, 'ipv6');

/** Vrai pour une adresse IP littérale publique ; faux pour tout le reste, nom d'hôte compris. */
export function isPublicAddress(address: string): boolean {
  const version = isIP(address);
  if (version === 4) return !forbiddenIpv4.check(address, 'ipv4');
  if (version === 6) return globalUnicastIpv6.check(address, 'ipv6') && !forbiddenIpv6.check(address, 'ipv6');
  return false;
}

/**
 * Adresse IP littérale d'une URL, sous la forme normalisée par l'analyseur WHATWG (qui ramène les notations
 * décimale, octale et hexadécimale à la forme pointée) ; undefined pour un nom d'hôte.
 */
export function hostAddressOf(url: URL): string | undefined {
  const host = url.hostname;
  const unbracketed = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  return isIP(unbracketed) === 0 ? undefined : unbracketed;
}
