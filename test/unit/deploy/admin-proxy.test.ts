import { readFileSync } from 'node:fs';
import { BlockList } from 'node:net';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

// Proxy inverse d'administration (deploy/proxy/, docs/08 §4) : l'application ne voit l'adresse réelle d'un
// client que si le proxy la fixe lui-même et si elle ne fait confiance qu'à l'adresse de ce proxy.
// Le comportement avec de vrais conteneurs est vérifié par test/deliverables/proxy.sh.

const ROOT = join(import.meta.dirname, '../../..');
const read = (path: string) => readFileSync(join(ROOT, path), 'utf8');
/** Contenu sans les lignes de commentaire. */
const code = (path: string) =>
  read(path)
    .split('\n')
    .filter((line) => !/^\s*#/.test(line))
    .join('\n');

const CONTAINER_CONF = 'deploy/proxy/nginx-container.conf.template';
const HOST_CONF = 'deploy/proxy/nginx-host.conf';

/** Première capture du motif, ou échec du test avec un message lisible. */
function capture(text: string, pattern: RegExp): string {
  const found = pattern.exec(text)?.[1];
  if (found === undefined) throw new Error(`motif introuvable : ${pattern}`);
  return found;
}

const composeDefault = (variable: string) =>
  capture(read('deploy/compose.yaml'), new RegExp(`\\$\\{${variable}:-([^}]+)\\}`));

function contains(cidr: string, address: string): boolean {
  const [network = '', prefix] = cidr.split('/');
  const list = new BlockList();
  list.addSubnet(network, Number(prefix), 'ipv4');
  return list.check(address, 'ipv4');
}

describe.each([CONTAINER_CONF, HOST_CONF])('%s', (path) => {
  const directive = (name: string) => capture(code(path), new RegExp(`^\\s*${name}\\s+([^;]+);`, 'm'));

  it("fixe X-Forwarded-For avec l'adresse qu'il voit, sans recopier celui du client", () => {
    expect(code(path)).toMatch(/^\s*proxy_set_header X-Forwarded-For \$remote_addr;/m);
    expect(code(path)).not.toMatch(/proxy_add_x_forwarded_for|\$http_x_forwarded/);
  });

  it("efface les autres en-têtes de proxy qu'un client pourrait forger", () => {
    expect(code(path)).toMatch(/^\s*proxy_set_header X-Forwarded-Host "";/m);
    expect(code(path)).toMatch(/^\s*proxy_set_header Forwarded "";/m);
  });

  it("transmet le schéma et l'hôte demandés", () => {
    expect(directive('proxy_set_header X-Forwarded-Proto')).toBe('$scheme');
    expect(directive('proxy_set_header Host')).toBe('$http_host');
  });

  it('accepte le plus gros envoi admis par défaut et le transmet en flux', () => {
    const maxUpload = Number(capture(read('deploy/lockmaster.example.toml'), /^max_upload_bytes = (\d+)/m));
    const megabytes = Number(capture(directive('client_max_body_size'), /^(\d+)m$/));

    expect(megabytes * 1024 * 1024).toBeGreaterThan(maxUpload);
    expect(directive('proxy_request_buffering')).toBe('off');
    expect(directive('proxy_buffering')).toBe('off');
  });

  it('limite les connexions et les délais de chaque client', () => {
    expect(code(path)).toMatch(/^\s*limit_conn_zone \$binary_remote_addr zone=\w+:\d+m;/m);
    expect(Number(capture(code(path), /^\s*limit_conn \w+ (\d+);/m))).toBeLessThan(128);
    expect(directive('client_header_timeout')).toBe('15s');
    expect(directive('client_body_timeout')).toBe('30s');
    expect(directive('send_timeout')).toBe('30s');
  });

  it('termine TLS en 1.2 au moins', () => {
    expect(directive('ssl_protocols')).toBe('TLSv1.2 TLSv1.3');
  });
});

describe('compose : adresse fixe du proxy', () => {
  it('est dans le sous-réseau et hors de la plage attribuée aux autres conteneurs', () => {
    const address = composeDefault('LOCKMASTER_PROXY_ADDRESS');

    expect(contains(composeDefault('LOCKMASTER_EGRESS_SUBNET'), address)).toBe(true);
    expect(contains(composeDefault('LOCKMASTER_EGRESS_RANGE'), address)).toBe(false);
  });

  it("le proxy n'est lancé que sur demande, sur le seul réseau de sortie de l'application", () => {
    const proxy = capture(read('deploy/compose.yaml'), /^ {2}proxy:.*\n((?: {4}.*\n|\s*\n)+)/m);

    expect(proxy).toMatch(/^ {4}profiles: \[proxy\]/m);
    expect(proxy).toMatch(/^ {4}networks:\n {6}egress:\n {8}ipv4_address: \$\{LOCKMASTER_PROXY_ADDRESS:-/m);
    expect(proxy).not.toMatch(/\b(scan|repo|clamav-update):/);
  });
});

describe('quadlets : proxy activé par socket', () => {
  const container = 'deploy/proxy/quadlet/lockmaster-proxy.container';
  const socket = 'deploy/proxy/quadlet/lockmaster-proxy.socket';

  it("a la même adresse fixe que compose, hors de la plage d'attribution du réseau", () => {
    const network = code('deploy/quadlet/lockmaster/lockmaster-egress.network');
    const address = capture(code(container), /^IP=(\S+)$/m);

    expect(address).toBe(composeDefault('LOCKMASTER_PROXY_ADDRESS'));
    expect(capture(network, /^Subnet=(\S+)$/m)).toBe(composeDefault('LOCKMASTER_EGRESS_SUBNET'));
    expect(capture(network, /^IPRange=(\S+)$/m)).toBe(composeDefault('LOCKMASTER_EGRESS_RANGE'));
  });

  it("reçoit ses sockets de systemd, sans port publié par Podman qui masquerait l'adresse", () => {
    expect(code(container)).not.toMatch(/^PublishPort=/m);
    expect(code(container)).toMatch(/^Environment="NGINX=3;4;"$/m);
    expect(code(container)).toMatch(/^Requires=lockmaster-proxy\.socket$/m);
    const port = capture(code(CONTAINER_CONF), /^\s*listen (\d+) ssl;/m);
    const streams = [...code(socket).matchAll(/^ListenStream=(\S+)$/gm)].map(([, stream]) => stream);
    expect(streams).toEqual([`0.0.0.0:${port}`, `[::]:${port}`]);
  });
});
