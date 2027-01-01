import { describe, expect, it } from 'vitest';
import { buildClientSetup } from '#domain/client-setup.js';
import type { ClientSetup, ClientSetupInput } from '#domain/client-setup.types.js';
import { type RepositoryDefinition, validateRepositoryDefinition } from '#domain/repository.js';

// Instructions de configuration d'un client (docs/03 §2.5, §3.5, §4.4) : contenu exact des fichiers par
// format, épinglage toujours présent, aucune valeur capable d'injecter une ligne.

const OPENPGP_KEY = '-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----\n';
const RSA_KEY = '-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n';
const OPENPGP_FINGERPRINT = '0123456789abcdef0123456789abcdef01234567';
const RSA_FINGERPRINT = `1a2b3c4d${'0'.repeat(56)}`;
const CREATED_AT = Date.parse('2027-03-04T10:00:00Z');

const deb: RepositoryDefinition = {
  name: 'debian-12.5',
  format: 'deb',
  distro: 'debian-12',
  codename: 'bookworm',
  components: ['main', 'extra'],
  archs: ['amd64', 'arm64'],
  channels: ['testing', 'stable'],
  originLabel: 'acme-debian',
  allowedNames: ['acme-*', 'libacme1'],
  public: true,
};
const rpm: RepositoryDefinition = {
  ...deb,
  name: 'rocky-9',
  format: 'rpm',
  distro: 'rocky-9',
  codename: null,
  components: ['main'],
  archs: ['x86_64'],
};
const apk: RepositoryDefinition = { ...rpm, name: 'alpine-3.20', format: 'apk', distro: 'alpine-3.20' };

function inputFor(repository: RepositoryDefinition, patch: Partial<ClientSetupInput> = {}): ClientSetupInput {
  const isApk = repository.format === 'apk';
  return {
    repository,
    channel: 'stable',
    key: {
      publicKey: isApk ? RSA_KEY : OPENPGP_KEY,
      fingerprint: isApk ? RSA_FINGERPRINT : OPENPGP_FINGERPRINT,
      createdAt: CREATED_AT,
    },
    publicUrl: 'https://repo.example.com',
    ...patch,
  };
}

const fileAt = (setup: ClientSetup, path: string) => setup.files.find((file) => file.path === path);
const warningCodes = (setup: ClientSetup) => setup.warnings.map((warning) => warning.code);
const codeError = (code: string) => expect.objectContaining({ code });

describe('apt', () => {
  const setup = buildClientSetup(inputFor(deb));

  it('écrit la clé, puis les préférences, puis la source', () => {
    expect(setup.client).toBe('apt');
    expect(setup.files.map((file) => [file.purpose, file.path, file.mode])).toEqual([
      ['key', '/usr/share/keyrings/lockmaster-debian-12.5-archive-keyring.asc', '0644'],
      ['pinning', '/etc/apt/preferences.d/lockmaster-debian-12.5.pref', '0644'],
      ['repository', '/etc/apt/sources.list.d/lockmaster-debian-12.5.sources', '0644'],
    ]);
    expect(setup.files[0]?.content).toBe(OPENPGP_KEY);
  });

  it('source deb822 avec Signed-By local', () => {
    expect(fileAt(setup, '/etc/apt/sources.list.d/lockmaster-debian-12.5.sources')?.content).toBe(
      [
        'Types: deb',
        'URIs: https://repo.example.com/apt/debian-12.5',
        'Suites: stable',
        'Components: main extra',
        'Signed-By: /usr/share/keyrings/lockmaster-debian-12.5-archive-keyring.asc',
        '',
      ].join('\n'),
    );
  });

  it('épingle sur l Origin et le Label du dépôt, à 100 puis à 500 pour ses noms', () => {
    expect(fileAt(setup, '/etc/apt/preferences.d/lockmaster-debian-12.5.pref')?.content).toBe(
      [
        'Package: *',
        'Pin: release o=acme-debian,l=acme-debian *',
        'Pin-Priority: 100',
        '',
        'Package: acme-* libacme1',
        'Pin: release o=acme-debian,l=acme-debian *',
        'Pin-Priority: 500',
        '',
      ].join('\n'),
    );
  });

  it('affiche l empreinte comme gpg et la commande qui la vérifie', () => {
    expect(setup.key).toEqual({
      path: '/usr/share/keyrings/lockmaster-debian-12.5-archive-keyring.asc',
      fingerprint: OPENPGP_FINGERPRINT,
      displayedFingerprint: '0123 4567 89AB CDEF 0123  4567 89AB CDEF 0123 4567',
      verifyCommand:
        'gpg --show-keys --with-fingerprint /usr/share/keyrings/lockmaster-debian-12.5-archive-keyring.asc',
    });
  });

  it('dépôt privé : auth.conf.d en 0600, limité au dépôt par la barre finale', () => {
    const closed = buildClientSetup(inputFor({ ...deb, public: false }));
    expect(fileAt(closed, '/etc/apt/auth.conf.d/lockmaster-debian-12.5.conf')).toEqual({
      purpose: 'credentials',
      path: '/etc/apt/auth.conf.d/lockmaster-debian-12.5.conf',
      mode: '0600',
      content:
        'machine https://repo.example.com/apt/debian-12.5/\nlogin REMPLACER_IDENTIFIANT\npassword REMPLACER_SECRET\n',
    });
    expect(warningCodes(closed)).toContain('CREDENTIALS_REQUIRED');
  });
});

describe('dnf', () => {
  const repoLines = [
    '[lockmaster-rocky-9_stable]',
    'name=lockmaster rocky-9 stable',
    'baseurl=https://repo.example.com/rpm/rocky-9/stable/$basearch',
    'enabled=1',
    'gpgcheck=1',
    'repo_gpgcheck=1',
    'gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-lockmaster-rocky-9',
    'includepkgs=acme-* libacme1',
    'excludepkgs=acme',
  ];

  it('fichier .repo vérifié et épinglé', () => {
    const setup = buildClientSetup(inputFor(rpm));
    expect(setup.client).toBe('dnf');
    expect(setup.files.map((file) => file.path)).toEqual([
      '/etc/pki/rpm-gpg/RPM-GPG-KEY-lockmaster-rocky-9',
      '/etc/yum.repos.d/lockmaster-rocky-9.repo',
    ]);
    expect(setup.files[1]).toMatchObject({ mode: '0644', content: `${repoLines.join('\n')}\n` });
    expect(setup.commands.map((command) => command.command)).toContain(
      'rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-lockmaster-rocky-9',
    );
  });

  it('dépôt privé : identifiants dans le .repo, en 0600', () => {
    const setup = buildClientSetup(inputFor({ ...rpm, public: false }));
    const lines = [...repoLines, 'username=REMPLACER_IDENTIFIANT', 'password=REMPLACER_SECRET'];
    expect(setup.files[1]).toMatchObject({ mode: '0600', content: `${lines.join('\n')}\n` });
  });
});

describe('apk', () => {
  const keyPath = '/etc/apk/keys/lockmaster-alpine-3.20-20270304-1a2b3c4d.rsa.pub';

  it('dépôt étiqueté et clé au nom exact', () => {
    const setup = buildClientSetup(inputFor(apk));
    expect(setup.client).toBe('apk');
    expect(setup.files).toEqual([
      { purpose: 'key', path: keyPath, mode: '0644', content: RSA_KEY },
      {
        purpose: 'repository',
        path: '/etc/apk/repositories.d/lockmaster-alpine-3.20.list',
        mode: '0644',
        content: '@alpine-3.20 https://repo.example.com/apk/alpine-3.20/stable\n',
      },
    ]);
    expect(setup.key).toMatchObject({ path: keyPath, displayedFingerprint: RSA_FINGERPRINT });
    expect(setup.commands.map((command) => command.command)).toContain('apk add PAQUET@alpine-3.20');
  });

  it('dépôt privé : identifiants dans l URL, en 0600', () => {
    const setup = buildClientSetup(inputFor({ ...apk, public: false }));
    expect(setup.files[1]).toMatchObject({
      mode: '0600',
      content: '@alpine-3.20 https://REMPLACER_IDENTIFIANT:REMPLACER_SECRET@repo.example.com/apk/alpine-3.20/stable\n',
    });
  });

  it('reste épinglé par son étiquette sans motif de nom', () => {
    const setup = buildClientSetup(inputFor({ ...apk, allowedNames: [] }));
    expect(setup.files[1]?.content).toMatch(/^@alpine-3\.20 /);
  });
});

describe('épinglage impossible', () => {
  it.each([
    ['aucun motif', []],
    ['motif qui couvre tout', ['acme-*', '*']],
    ['motif fait de plusieurs étoiles', ['**']],
  ])('refuse apt et dnf : %s', (_label, allowedNames) => {
    for (const repository of [deb, rpm]) {
      expect(() => buildClientSetup(inputFor({ ...repository, allowedNames }))).toThrow(
        codeError('CLIENT_SETUP_NOT_PINNED'),
      );
    }
  });
});

describe('motifs de noms', () => {
  // apt : `/regex/`, fnmatch (`?`, `[`), `src:` et `:arch` ; dnf : `?`, `[`, `!`, `{` et la virgule, qui sépare.
  const SPECIAL = ['/', '?', '[', ']', '!', '{', '}', ',', ':', ' ', '\t', '\n', '\r', '\0', '\\', '#', '$', '%', '='];

  it.each(SPECIAL.map((char) => [JSON.stringify(char), char]))(
    'caractère refusé dans un motif : %s',
    (_label, char) => {
      for (const repository of [deb, rpm]) {
        const altered = { ...repository, allowedNames: [`acme${char}x`] };
        expect(() => validateRepositoryDefinition(altered)).toThrow(codeError('REPO_INVALID'));
        expect(() => buildClientSetup(inputFor(altered))).toThrow(codeError('REPO_INVALID'));
      }
    },
  );
});

describe('motifs trop larges', () => {
  it.each(['lib*', 'python3-*', 'PHP-*', 'a*', 'x-*'])('avertit pour %s, en apt et en dnf', (pattern) => {
    for (const repository of [deb, rpm]) {
      const setup = buildClientSetup(inputFor({ ...repository, allowedNames: ['acme-*', pattern] }));
      const warning = setup.warnings.find((entry) => entry.code === 'BROAD_NAME_PATTERN');
      expect(warning?.message).toContain(pattern);
      expect(warning?.message).not.toContain('acme-*');
    }
  });

  it('avertit pour un motif apt sans début fixe', () => {
    const setup = buildClientSetup(inputFor({ ...deb, allowedNames: ['*-dev'] }));
    expect(warningCodes(setup)).toContain('BROAD_NAME_PATTERN');
  });

  it('ne dit rien pour un nom exact, un préfixe propre, ou apk', () => {
    const narrow = { allowedNames: ['acme-*', 'python3', 'libacme*'] };
    for (const repository of [deb, rpm]) {
      const setup = buildClientSetup(inputFor({ ...repository, ...narrow }));
      expect(warningCodes(setup)).not.toContain('BROAD_NAME_PATTERN');
    }
    const tagged = buildClientSetup(inputFor({ ...apk, allowedNames: ['lib*'] }));
    expect(warningCodes(tagged)).not.toContain('BROAD_NAME_PATTERN');
  });
});

describe('identifiant dnf', () => {
  it('ne confond pas le canal b-stable du dépôt a et le canal stable du dépôt a-b', () => {
    const sectionOf = (name: string, channel: string) => {
      const repository = { ...rpm, name, channels: [channel] };
      return buildClientSetup(inputFor(repository, { channel })).files.at(-1)?.content.split('\n')[0];
    };
    expect(sectionOf('a', 'b-stable')).toBe('[lockmaster-a_b-stable]');
    expect(sectionOf('a-b', 'stable')).toBe('[lockmaster-a-b_stable]');
  });
});

describe('Origin réservée', () => {
  it('refuse l Origin d une distribution, même pour un dépôt déjà en base', () => {
    expect(() => buildClientSetup(inputFor({ ...deb, originLabel: 'Debian' }))).toThrow(
      codeError('REPO_ORIGIN_RESERVED'),
    );
  });
});

describe('valeurs insérées', () => {
  it('normalise l URL publique', () => {
    const setup = buildClientSetup(inputFor(deb, { publicUrl: 'HTTPS://Repo.Example.com:443/miroir/./a//' }));
    expect(setup.files.at(-1)?.content).toContain('\nURIs: https://repo.example.com/miroir/a/apt/debian-12.5\n');
  });

  it.each([
    ['illisible', 'pas une url'],
    ['autre protocole', 'file:///srv/repo'],
    ['identifiants', 'https://user:secret@repo.example.com'],
    ['paramètres', 'https://repo.example.com/?a=b'],
    ['fragment', 'https://repo.example.com/#x'],
    ['variable dnf dans le chemin', 'https://repo.example.com/$releasever'],
    ['virgule, séparateur de baseurl', 'https://repo.example.com/a,b'],
    ['espace', 'https://repo.example.com/a b'],
    ['séquence encodée', 'https://repo.example.com/%0agpgcheck=0'],
    ['variable dnf dans l hôte', 'https://$basearch.example.com/'],
  ])('refuse une URL publique : %s', (_label, publicUrl) => {
    expect(() => buildClientSetup(inputFor(rpm, { publicUrl }))).toThrow(codeError('CLIENT_SETUP_URL_INVALID'));
  });

  it('signale une URL http', () => {
    expect(warningCodes(buildClientSetup(inputFor(deb, { publicUrl: 'http://repo.test' })))).toContain('PLAIN_HTTP');
    expect(warningCodes(buildClientSetup(inputFor(deb)))).not.toContain('PLAIN_HTTP');
  });

  it.each([
    ['nom', { name: 'a\nb' }],
    ['Origin', { originLabel: 'x\nPin-Priority: 1000' }],
    ['composant', { components: ['main\nTrusted: yes'] }],
  ])('refuse un saut de ligne : %s', (_label, patch) => {
    expect(() => buildClientSetup(inputFor({ ...deb, ...patch }))).toThrow(codeError('REPO_INVALID'));
  });

  it('refuse un canal étranger au dépôt', () => {
    expect(() => buildClientSetup(inputFor(deb, { channel: 'autre' }))).toThrow(codeError('CHANNEL_NOT_FOUND'));
  });

  it.each([
    ['clé privée', { publicKey: '-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n' }],
    ['texte autour de la clé', { publicKey: `x\n${OPENPGP_KEY}` }],
    ['clé RSA pour un dépôt deb', { publicKey: RSA_KEY }],
    ['empreinte illisible', { fingerprint: 'abc' }],
    ['empreinte d une clé apk', { fingerprint: RSA_FINGERPRINT }],
  ])('refuse une clé inattendue : %s', (_label, patch) => {
    const input = inputFor(deb);
    expect(() => buildClientSetup({ ...input, key: { ...input.key, ...patch } })).toThrow(
      codeError('CLIENT_SETUP_KEY_UNAVAILABLE'),
    );
  });
});
