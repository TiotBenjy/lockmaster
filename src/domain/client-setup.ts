import type {
  ClientCommand,
  ClientFile,
  ClientKey,
  ClientSetup,
  ClientSetupInput,
  SetupClient,
  SetupKeySource,
  SetupWarning,
} from './client-setup.types.js';
import { LockmasterError } from './errors.js';
import { aptPinnedNames, dnfPinning, isBroadPattern } from './name-pinning.js';
import { validateRepositoryDefinition } from './repository.js';
import { apkKeyFile, aptKeyringFiles, rpmKeyFile } from './repository-keys.js';
import type { RepoFormat } from './signing-key.js';

// Instructions de configuration d'un client apt, dnf ou apk (docs/03 §2.5, §3.5 et §4.4).
// - SEC-03 : la clé est un fichier local, rendu avec son empreinte ; aucune instruction ne la télécharge
//   depuis le serveur de dépôt, et aucune ne désactive une vérification.
// - SEC-02 : le dépôt est toujours épinglé. Sans motif de nom exploitable, apt et dnf sont refusés.
// - Chaque valeur insérée est revalidée ici, même lue en base : aucune ne peut ajouter une ligne ou une
//   option à un fichier de configuration.
// - Dépôt privé : des marqueurs à remplacer, jamais un secret.

const LOGIN_MARKER = 'REMPLACER_IDENTIFIANT';
const SECRET_MARKER = 'REMPLACER_SECRET';
const PACKAGE_MARKER = 'PAQUET';

const CLIENT_OF_FORMAT: Readonly<Record<RepoFormat, SetupClient>> = { deb: 'apt', rpm: 'dnf', apk: 'apk' };

/** Nom d'hôte ou adresse IPv4, port facultatif : ni variable dnf (`$`), ni séparateur de liste (`,`, espace). */
const PUBLIC_HOST = /^[a-z0-9]([a-z0-9._-]*[a-z0-9])?(:[0-9]{1,5})?$/;
/** Chemin sans `%` ni `$` : rien à décoder ni à substituer côté client. */
const PUBLIC_PATH = /^[A-Za-z0-9._~/-]*$/;
const OPENPGP_FINGERPRINT = /^[0-9a-f]{40}$/;
const SHA256_FINGERPRINT = /^[0-9a-f]{64}$/;
const OPENPGP_PUBLIC_KEY =
  /^-----BEGIN PGP PUBLIC KEY BLOCK-----\n[A-Za-z0-9+/=:. \n]+\n-----END PGP PUBLIC KEY BLOCK-----\n*$/;
const PEM_PUBLIC_KEY = /^-----BEGIN PUBLIC KEY-----\n[A-Za-z0-9+/=\n]+\n-----END PUBLIC KEY-----\n*$/;

interface SetupContext extends ClientSetupInput {
  /** URL publique normalisée, sans barre finale. */
  readonly baseUrl: string;
}

type FormatInstructions = Pick<ClientSetup, 'key' | 'files' | 'commands'>;

const lines = (...values: readonly string[]): string => `${values.join('\n')}\n`;

function normalizePublicUrl(value: string): string {
  const invalid = new LockmasterError(
    'CLIENT_SETUP_URL_INVALID',
    "public_url de la cible inutilisable dans une configuration client (nom d'hôte ou IPv4, chemin simple)",
  );
  if (!URL.canParse(value)) throw invalid;
  const url = new URL(value);
  const isHttp = url.protocol === 'https:' || url.protocol === 'http:';
  const hasExtraParts = url.username !== '' || url.password !== '' || url.search !== '' || url.hash !== '';
  if (!isHttp || hasExtraParts) throw invalid;
  if (!PUBLIC_HOST.test(url.host) || !PUBLIC_PATH.test(url.pathname)) throw invalid;
  return `${url.protocol}//${url.host}${url.pathname.replace(/\/+$/, '')}`;
}

/** Clé publique seule, du type attendu par le format : jamais un autre bloc ni du texte autour. */
function publicKeyContent(key: SetupKeySource, format: RepoFormat): string {
  const content = key.publicKey.replaceAll('\r\n', '\n');
  const isApk = format === 'apk';
  const keyPattern = isApk ? PEM_PUBLIC_KEY : OPENPGP_PUBLIC_KEY;
  const fingerprintPattern = isApk ? SHA256_FINGERPRINT : OPENPGP_FINGERPRINT;
  if (!keyPattern.test(content) || !fingerprintPattern.test(key.fingerprint)) {
    throw new LockmasterError('CLIENT_SETUP_KEY_UNAVAILABLE', 'clé publique du dépôt illisible ou inattendue');
  }
  return content;
}

/** Empreinte v4 présentée comme `gpg --with-fingerprint` : dix groupes de quatre, deux espaces au milieu. */
function gpgFingerprint(fingerprint: string): string {
  const groups = fingerprint.toUpperCase().match(/.{4}/g) ?? [];
  return `${groups.slice(0, 5).join(' ')}  ${groups.slice(5).join(' ')}`;
}

function openPgpClientKey(path: string, fingerprint: string): ClientKey {
  return {
    path,
    fingerprint,
    displayedFingerprint: gpgFingerprint(fingerprint),
    verifyCommand: `gpg --show-keys --with-fingerprint ${path}`,
  };
}

function aptInstructions(context: SetupContext): FormatInstructions {
  const { repository, channel, baseUrl } = context;
  const { name, originLabel } = repository;
  const keyPath = `/usr/share/keyrings/${aptKeyringFiles(name).armored}`;
  const url = `${baseUrl}/apt/${name}`;
  const files: ClientFile[] = [
    { purpose: 'key', path: keyPath, mode: '0644', content: publicKeyContent(context.key, 'deb') },
  ];
  if (!repository.public) {
    // Protocole écrit : sans lui, apt n'envoie pas les identifiants en http. Barre finale : apt compare des
    // débuts de chemin, `/apt/a` enverrait aussi les identifiants à `/apt/ab` (constaté, apt 2.6 et 3.0).
    const content = lines(`machine ${url}/`, `login ${LOGIN_MARKER}`, `password ${SECRET_MARKER}`);
    files.push({ purpose: 'credentials', path: `/etc/apt/auth.conf.d/lockmaster-${name}.conf`, mode: '0600', content });
  }
  // Label publié : « <Origin> <canal> » (docs/03 §2.4). L'étoile couvre tous les canaux : si le serveur sert le
  // Release signé d'un autre canal, l'épinglage tient encore, alors qu'un Label exact ne correspondrait plus et
  // laisserait tout à 500. Une distribution de même Origin n'est pas touchée : son Label n'a pas cette forme.
  const pin = `Pin: release o=${originLabel},l=${originLabel} *`;
  files.push(
    {
      purpose: 'pinning',
      // `.pref` obligatoire : apt ignore tout fichier d'une autre extension, et `lockmaster-debian-12.5`
      // en aurait une (`.5`) ; le dépôt resterait alors à la priorité 500 (constaté, apt 2.6 et 3.0).
      path: `/etc/apt/preferences.d/lockmaster-${name}.pref`,
      mode: '0644',
      content: lines(
        'Package: *',
        pin,
        'Pin-Priority: 100',
        '',
        `Package: ${aptPinnedNames(repository.allowedNames).join(' ')}`,
        pin,
        'Pin-Priority: 500',
      ),
    },
    {
      purpose: 'repository',
      path: `/etc/apt/sources.list.d/lockmaster-${name}.sources`,
      mode: '0644',
      content: lines(
        'Types: deb',
        `URIs: ${url}`,
        `Suites: ${channel}`,
        `Components: ${repository.components.join(' ')}`,
        `Signed-By: ${keyPath}`,
      ),
    },
  );
  return {
    key: openPgpClientKey(keyPath, context.key.fingerprint),
    files,
    commands: [
      { purpose: 'refresh', command: 'apt-get update' },
      { purpose: 'install', command: `apt-get install ${PACKAGE_MARKER}` },
    ],
  };
}

function dnfInstructions(context: SetupContext): FormatInstructions {
  const { repository, channel, baseUrl } = context;
  const { name } = repository;
  const keyPath = `/etc/pki/rpm-gpg/${rpmKeyFile(name)}`;
  // `_` est interdit dans un nom de dépôt et de canal : avec un tiret, le canal `b-stable` du dépôt `a` et le
  // canal `stable` du dépôt `a-b` auraient la même section, et dnf n'en garderait qu'une.
  const repoId = `lockmaster-${name}_${channel}`;
  const { include, exclude } = dnfPinning(repository.allowedNames);
  const repoLines = [
    `[${repoId}]`,
    `name=lockmaster ${name} ${channel}`,
    `baseurl=${baseUrl}/rpm/${name}/${channel}/$basearch`,
    'enabled=1',
    'gpgcheck=1',
    'repo_gpgcheck=1',
    `gpgkey=file://${keyPath}`,
    `includepkgs=${include.join(' ')}`,
  ];
  if (exclude.length > 0) repoLines.push(`excludepkgs=${exclude.join(' ')}`);
  if (!repository.public) repoLines.push(`username=${LOGIN_MARKER}`, `password=${SECRET_MARKER}`);
  return {
    key: openPgpClientKey(keyPath, context.key.fingerprint),
    files: [
      { purpose: 'key', path: keyPath, mode: '0644', content: publicKeyContent(context.key, 'rpm') },
      {
        purpose: 'repository',
        path: `/etc/yum.repos.d/lockmaster-${name}.repo`,
        mode: repository.public ? '0644' : '0600',
        content: lines(...repoLines),
      },
    ],
    commands: [
      { purpose: 'import-key', command: `rpm --import ${keyPath}` },
      { purpose: 'refresh', command: `dnf makecache --repo=${repoId}` },
      { purpose: 'install', command: `dnf install ${PACKAGE_MARKER}` },
    ],
  };
}

/**
 * apk : l'étiquette `@<dépôt>` épingle (un paquet n'en vient que s'il est demandé avec elle), les motifs de
 * noms ne servent pas. Fichier propre au dépôt sous repositories.d : apk n'y lit que les `.list` (constaté,
 * apk-tools 2.14.4 et 2.14.12), et il se remplace en entier au lieu de s'ajouter à /etc/apk/repositories.
 */
function apkInstructions(context: SetupContext): FormatInstructions {
  const { repository, channel, baseUrl, key } = context;
  const { name } = repository;
  const content = publicKeyContent(key, 'apk');
  const keyPath = `/etc/apk/keys/${apkKeyFile({ ...key, repoName: name })}`;
  let url = `${baseUrl}/apk/${name}/${channel}`;
  if (!repository.public) url = url.replace('://', `://${LOGIN_MARKER}:${SECRET_MARKER}@`);
  return {
    key: {
      path: keyPath,
      fingerprint: key.fingerprint,
      displayedFingerprint: key.fingerprint,
      // Le corps du PEM est le SPKI DER en base64 : busybox suffit, sans openssl (absent d'une image Alpine).
      verifyCommand: `grep -v '^-----' ${keyPath} | base64 -d | sha256sum`,
    },
    files: [
      { purpose: 'key', path: keyPath, mode: '0644', content },
      {
        purpose: 'repository',
        path: `/etc/apk/repositories.d/lockmaster-${name}.list`,
        mode: repository.public ? '0644' : '0600',
        content: lines(`@${name} ${url}`),
      },
    ],
    commands: [
      // Depuis apk-tools 2.14.9 au moins, `apk update` seul garde un index de moins de 4 heures (docs/03 §4.4).
      { purpose: 'refresh', command: 'apk --cache-max-age 0 update' },
      { purpose: 'install', command: `apk add ${PACKAGE_MARKER}@${name}` },
    ],
  };
}

const INSTRUCTIONS: Readonly<Record<RepoFormat, (context: SetupContext) => FormatInstructions>> = {
  deb: aptInstructions,
  rpm: dnfInstructions,
  apk: apkInstructions,
};

function setupWarnings(context: SetupContext): SetupWarning[] {
  const warnings: SetupWarning[] = [
    {
      code: 'KEY_OUT_OF_BAND',
      message:
        'Déposer la clé par la gestion de configuration ou une image de base, jamais depuis le serveur de dépôt, ' +
        "et comparer l'empreinte affichée avant de continuer.",
    },
  ];
  if (!context.repository.public) {
    warnings.push({
      code: 'CREDENTIALS_REQUIRED',
      message:
        `Dépôt privé : remplacer ${LOGIN_MARKER} et ${SECRET_MARKER} par des identifiants du dépôt, ` +
        'et garder le fichier en mode 0600.',
    });
  }
  if (context.baseUrl.startsWith('http://')) {
    warnings.push({
      code: 'PLAIN_HTTP',
      message: 'URL en http : les signatures restent vérifiées, mais le trafic et les identifiants circulent en clair.',
    });
  }
  // apk n'épingle pas par motifs mais par étiquette.
  const isPinnedByName = context.repository.format !== 'apk';
  const broadPatterns = context.repository.allowedNames.filter(isBroadPattern);
  if (isPinnedByName && broadPatterns.length > 0) {
    warnings.push({
      code: 'BROAD_NAME_PATTERN',
      message:
        `Motifs de noms larges (${broadPatterns.join(', ')}) : le dépôt peut remplacer les paquets de la ` +
        'distribution qui y correspondent. Préférer un préfixe propre à votre organisation.',
    });
  }
  return warnings;
}

/** Client qui lit les dépôts de ce format. */
export function clientOfFormat(format: RepoFormat): SetupClient {
  return CLIENT_OF_FORMAT[format];
}

/** Instructions complètes pour un canal d'un dépôt ; lève un code stable plutôt qu'un rendu non sûr. */
export function buildClientSetup(input: ClientSetupInput): ClientSetup {
  const { repository, channel } = input;
  validateRepositoryDefinition(repository);
  if (!repository.channels.includes(channel)) {
    throw new LockmasterError('CHANNEL_NOT_FOUND', `canal inconnu du dépôt ${repository.name}`);
  }
  const context: SetupContext = { ...input, baseUrl: normalizePublicUrl(input.publicUrl) };
  const { key, files, commands } = INSTRUCTIONS[repository.format](context);
  const verifyKey: ClientCommand = { purpose: 'verify-key', command: key.verifyCommand };
  return {
    client: clientOfFormat(repository.format),
    channel,
    architectures: repository.archs,
    key,
    files,
    commands: [verifyKey, ...commands],
    warnings: setupWarnings(context),
  };
}
