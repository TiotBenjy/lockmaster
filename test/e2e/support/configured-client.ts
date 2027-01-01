// Client apt ou dnf des tests e2e, configuré exactement par les fichiers et les commandes que rend
// buildClientSetup (docs/03 §2.5 et §3.5). Les dépôts de la distribution sont retirés : le test ne dépend pas
// d'Internet. Seul ajout : le certificat de test du serveur, accepté par le système.

import { readFile } from 'node:fs/promises';
import type { ConfiguredClient, ConfiguredClientOptions } from './configured-client.types.js';
import { pinnedImage, startContainer } from './containers.js';
import type { Container } from './containers.types.js';

const OUTPUT_PATH = '/var/tmp/lockmaster-client.out';
const OUTPUT_TAIL_BYTES = 8192;
const PACKAGE_NAME = /^[a-z0-9][a-z0-9+._-]*$/;

/** Ce qui distingue les deux familles : sources d'origine, certificats, lecture d'une version installée. */
const FAMILIES = {
  apt: {
    prepare: [
      'rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*',
      'cat > /etc/lockmaster-test-ca.crt',
      `echo 'Acquire::https::CaInfo "/etc/lockmaster-test-ca.crt";' > /etc/apt/apt.conf.d/50lockmaster-test-tls`,
    ],
    version: (name: string) =>
      `dpkg-query -W -f='\${db:Status-Abbrev}\${Version}' ${name} 2>/dev/null | sed -n 's/^ii //p'`,
  },
  dnf: {
    prepare: [
      'rm -f /etc/yum.repos.d/*',
      'cat > /etc/pki/ca-trust/source/anchors/lockmaster-test.crt',
      'update-ca-trust',
    ],
    version: (name: string) => `rpm -q --qf '%{VERSION}-%{RELEASE}' ${name} 2>/dev/null || true`,
  },
};

function checkedName(name: string): string {
  if (!PACKAGE_NAME.test(name)) throw new Error(`nom de paquet refusé : ${name}`);
  return name;
}

async function prepareContainer(container: Container, options: ConfiguredClientOptions): Promise<void> {
  const { setup, caPath } = options;
  await container.sh(FAMILIES[setup.client === 'apt' ? 'apt' : 'dnf'].prepare.join(' && '), await readFile(caPath));
  for (const { path, mode, content } of setup.files) {
    await container.sh(`mkdir -p "$(dirname '${path}')" && cat > '${path}' && chmod ${mode} '${path}'`, content);
  }
}

export async function startConfiguredClient(options: ConfiguredClientOptions): Promise<ConfiguredClient> {
  const { setup } = options;
  const family = setup.client === 'apt' ? FAMILIES.apt : FAMILIES.dnf;
  const container = await startContainer(pinnedImage(options.distribution), { network: options.network });

  async function run(command: string) {
    const exitText = await container.sh(
      `export LC_ALL=C DEBIAN_FRONTEND=noninteractive; { ${command} ; } > ${OUTPUT_PATH} 2>&1 < /dev/null; echo $?`,
    );
    if (!/^\d+\n$/.test(exitText)) throw new Error(`code de sortie illisible : ${exitText.slice(0, 50)}`);
    const output = await container.sh(`tail -c ${OUTPUT_TAIL_BYTES} ${OUTPUT_PATH}`);
    return { exitCode: Number(exitText), output };
  }

  const commandOf = (purpose: string) => setup.commands.find((entry) => entry.purpose === purpose)?.command;

  try {
    await prepareContainer(container, options);
    const importKey = commandOf('import-key');
    if (importKey !== undefined) {
      const { exitCode, output } = await run(importKey);
      if (exitCode !== 0) throw new Error(`${importKey} : ${output}`);
    }
  } catch (error) {
    await container.stop();
    throw error;
  }

  return {
    run,
    command: (purpose, ...packages) => {
      const shown = commandOf(purpose);
      if (shown === undefined) throw new Error(`commande ${purpose} absente de la configuration`);
      const words = shown.split(' ');
      // Dernier mot de la commande d'installation : le nom de paquet d'exemple.
      const kept = purpose === 'install' ? words.slice(0, -1) : words;
      return run([...kept, '-y', ...packages.map(checkedName)].join(' '));
    },
    installedVersion: async (name) => {
      const version = (await container.sh(family.version(checkedName(name)))).trim();
      return version === '' || version.includes('not installed') ? undefined : version;
    },
    stop: () => container.stop(),
  };
}
