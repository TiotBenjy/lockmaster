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

  it("compte les connexions par IPv4 ou par /64 IPv6, comme l'application", () => {
    const map = capture(code(path), /^map \$binary_remote_addr \$\w*client_key \{\n((?:.*\n)+?)\}/m);
    const lines = map
      .split('\n')
      .map((line) => line.trim())
      .filter((line) => line !== '');

    // L'ordre compte : une IPv4 mappée (::ffff:a.b.c.d) est reconnue avant la règle du /64.
    expect(lines).toEqual([
      'default $binary_remote_addr;',
      '"~(?s)^\\x00{10}\\xff\\xff(?<mapped4>.{4})$" $mapped4;',
      '"~(?s)^(?<net64>.{8}).{8}$" $net64;',
    ]);
    expect(code(path)).toMatch(/^\s*limit_conn_zone \$\w*client_key zone=\w+:\d+m;/m);
  });

  it('journalise sans chaîne de requête ni Referer', () => {
    const format = capture(code(path), /^log_format \w+ escape=json\n((?:\s+'.*\n)+)/m);

    expect(format).toContain('$uri');
    expect(code(path)).not.toMatch(/\$request\b|\$args|\$query_string|\$request_uri|\$http_referer|\$arg_/);
    expect(code(path)).toMatch(/^ {4}access_log \S+ lockmaster_admin_json;/m);
    // Le journal d'erreurs écrit la ligne de requête et le Referer dès le niveau « error ».
    expect(directive('error_log')).toMatch(/ crit$/);
  });

  it("n'offre en TLS 1.2 que des suites ECDHE avec chiffrement authentifié", () => {
    const suites = directive('ssl_ciphers').split(':');

    expect(suites.length).toBeGreaterThan(0);
    for (const suite of suites) expect(suite).toMatch(/^ECDHE-(ECDSA|RSA)-(AES\d+-GCM|CHACHA20-POLY1305)/);
  });

  it('limite les connexions et les délais de chaque client', () => {
    expect(Number(capture(code(path), /^\s*limit_conn \w+ (\d+);/m))).toBeLessThan(128);
    expect(directive('client_header_timeout')).toBe('15s');
    expect(directive('client_body_timeout')).toBe('30s');
    expect(directive('send_timeout')).toBe('30s');
    // Application injoignable : le client reçoit l'échec sans attendre les 60 s par défaut de nginx.
    expect(directive('proxy_connect_timeout')).toBe('5s');
  });

  it('termine TLS en 1.2 au moins', () => {
    expect(directive('ssl_protocols')).toBe('TLSv1.2 TLSv1.3');
  });
});

describe('proxy en conteneur : configuration principale de nginx', () => {
  const main = () => code('deploy/proxy/nginx-main.conf');

  it("admet plus de connexions que les 1024 par processus de l'image, sans journal au format par défaut", () => {
    expect(Number(capture(main(), /^\s*worker_connections (\d+);/m))).toBeGreaterThanOrEqual(8192);
    expect(main()).toMatch(/^\s*access_log off;/m);
  });
});

describe('compose : proxy', () => {
  const proxy = () => capture(read('deploy/compose.yaml'), /^ {2}proxy:.*\n((?: {4}.*\n|\s*\n)+)/m);

  it('a une adresse dans le sous-réseau et hors de la plage attribuée aux autres conteneurs', () => {
    const address = composeDefault('LOCKMASTER_PROXY_ADDRESS');

    expect(contains(composeDefault('LOCKMASTER_EGRESS_SUBNET'), address)).toBe(true);
    expect(contains(composeDefault('LOCKMASTER_EGRESS_RANGE'), address)).toBe(false);
  });

  it("n'est lancé que sur demande, sur le seul réseau de sortie de l'application", () => {
    expect(proxy()).toMatch(/^ {4}profiles: \[proxy\]/m);
    expect(proxy()).toMatch(/^ {4}networks:\n {6}egress:\n {8}ipv4_address: \$\{LOCKMASTER_PROXY_ADDRESS:-/m);
    expect(proxy()).not.toMatch(/\b(scan|repo|clamav-update):/);
  });

  it('ne monte que sa configuration et son certificat, en lecture seule', () => {
    const list = capture(proxy(), /^ {4}volumes:\n((?: {6}- .*\n)+)/m);

    expect([...list.matchAll(/^ {6}- (\S+)/gm)].map(([, mount]) => mount)).toEqual([
      './proxy/nginx-main.conf:/etc/nginx/nginx.conf:ro,z',
      './proxy/nginx-container.conf.template:/etc/nginx/templates/default.conf.template:ro,z',
      './proxy/tls:/etc/nginx/tls:ro,z',
    ]);
  });
});

describe('quadlets : proxy activé par socket', () => {
  const container = () => code('deploy/proxy/quadlet/lockmaster-proxy.container');
  const socket = () => code('deploy/proxy/quadlet/lockmaster-proxy.socket');
  const network = () => code('deploy/proxy/quadlet/lockmaster-admin.network');
  const dropIn = () => code('deploy/proxy/quadlet/lockmaster.container.d/admin-network.conf');
  const values = (text: string, key: string) =>
    [...text.matchAll(new RegExp(`^${key}=(.+)$`, 'gm'))].map(([, value]) => value);

  it("ne partage avec l'application qu'un réseau interne, sans route vers l'extérieur", () => {
    expect(values(container(), 'Network')).toEqual(['lockmaster-admin.network']);
    expect(values(dropIn(), 'Network')).toEqual(['lockmaster-admin.network']);
    expect(values(network(), 'Internal')).toEqual(['true']);
  });

  it("a une adresse fixe hors de la plage d'attribution de ce réseau", () => {
    const [address = ''] = values(container(), 'IP');
    const [subnet = ''] = values(network(), 'Subnet');
    const [range = ''] = values(network(), 'IPRange');

    expect(contains(subnet, address)).toBe(true);
    expect(contains(range, address)).toBe(false);
  });

  it('ne fige pas le réseau de sortie des installations existantes', () => {
    expect(code('deploy/quadlet/lockmaster/lockmaster-egress.network')).not.toMatch(/^(Subnet|IPRange)=/m);
  });

  it('ne monte que sa configuration et son certificat, en lecture seule', () => {
    expect(values(container(), 'Volume')).toEqual([
      '%h/nginx/admin-main.conf:/etc/nginx/nginx.conf:ro,z',
      '%h/nginx/admin.conf.template:/etc/nginx/templates/default.conf.template:ro,z',
      '%h/nginx/admin-tls:/etc/nginx/tls:ro,z',
    ]);
  });

  it("reçoit ses sockets de systemd, sans port publié par Podman qui masquerait l'adresse", () => {
    expect(values(container(), 'PublishPort')).toEqual([]);
    expect(container()).toMatch(/^Environment="NGINX=3;4;"$/m);
    expect(values(container(), 'Requires')).toEqual(['lockmaster-proxy.socket']);
    const port = capture(code(CONTAINER_CONF), /^\s*listen (\d+) ssl;/m);
    expect(values(socket(), 'ListenStream')).toEqual([`0.0.0.0:${port}`, `[::]:${port}`]);
    // Un socket commun aux deux familles donnerait des IPv4 mappées à nginx.
    expect(values(socket(), 'BindIPv6Only')).toEqual(['ipv6-only']);
  });
});

describe("pare-feu : limite de connexions sur le port d'administration", () => {
  const rules = () => code('deploy/proxy/lockmaster-admin.nft');

  it("ne limite que les connexions destinées à l'hôte, pas celles qu'il route", () => {
    const limits = rules()
      .split('\n')
      .filter((line) => line.includes('ct count'));

    expect(limits).toHaveLength(2);
    for (const limit of limits) {
      expect(limit.trim()).toMatch(/^fib daddr type local tcp dport \$admin_port /);
    }
  });

  it('se recharge sans doubler les règles', () => {
    // La déclaration vide rend la suppression possible au premier chargement.
    expect(rules()).toMatch(
      /^table inet lockmaster_admin \{\}\ndelete table inet lockmaster_admin\n+table inet lockmaster_admin \{$/m,
    );
  });
});
