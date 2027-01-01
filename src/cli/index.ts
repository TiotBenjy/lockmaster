import { parseArgs } from 'node:util';
import { LockmasterError } from '#domain/errors.js';
import { EXIT } from '#system/exit-codes.js';
import packageJson from '../../package.json' with { type: 'json' };
import { auditExportCommand, auditVerifyCommand } from './commands/audit.js';
import { configCheckCommand, configShowCommand } from './commands/config.js';
import { healthcheckCommand } from './commands/healthcheck.js';
import { initCommand } from './commands/init.js';
import { keysGenMasterCommand } from './commands/keys.js';
import { publishCommand } from './commands/publish.js';
import { repoCreateCommand, repoListCommand } from './commands/repo.js';
import { serveCommand } from './commands/serve.js';
import { targetsCheckCommand, targetsListCommand } from './commands/targets.js';
import { tokenCreateCommand, tokenListCommand, tokenRevokeCommand } from './commands/token.js';
import {
  userAddCommand,
  userDisableCommand,
  userEnableCommand,
  userListCommand,
  userPasswdCommand,
  userReleaseCommand,
} from './commands/user.js';
import type { CliRuntime, CommandContext } from './context.js';

export type { CliRuntime } from './context.js';

// Point d'entrée de la CLI (docs/06 §4) : analyse des arguments (node:util), refus de root sauf
// pour init, conversion des erreurs typées en codes de sortie. Une erreur inattendue ne fuit pas.

interface Command {
  words: readonly string[];
  options: readonly string[];
  allowRoot: boolean;
  summary: string;
  /** La commande accepte un argument après ses mots (`targets check [T]`). */
  acceptsOperand?: boolean;
  run: (ctx: CommandContext) => Promise<number>;
}

const COMMANDS: readonly Command[] = [
  { words: ['serve'], options: ['config'], allowRoot: false, summary: 'démarre le service', run: serveCommand },
  {
    words: ['init'],
    options: ['config', 'non-interactive', 'admin-password-file', 'admin-username'],
    allowRoot: true,
    summary: 'initialise les clés maîtresses et la base (idempotent)',
    run: initCommand,
  },
  {
    words: ['config', 'check'],
    options: ['config'],
    allowRoot: false,
    summary: 'valide la configuration',
    run: configCheckCommand,
  },
  {
    words: ['config', 'show'],
    options: ['config'],
    allowRoot: false,
    summary: 'affiche la configuration effective',
    run: configShowCommand,
  },
  {
    words: ['healthcheck'],
    options: ['config'],
    allowRoot: false,
    summary: 'sonde /healthz (code de retour)',
    run: healthcheckCommand,
  },
  {
    words: ['keys', 'gen-master'],
    options: ['out'],
    allowRoot: false,
    summary: 'génère une clé maîtresse',
    run: keysGenMasterCommand,
  },
  {
    words: ['audit', 'verify'],
    options: ['config', 'anchor', 'trusted-fingerprint'],
    allowRoot: false,
    summary: "vérifie la chaîne d'audit et ses points de contrôle",
    run: auditVerifyCommand,
  },
  {
    words: ['audit', 'export'],
    options: ['config'],
    allowRoot: false,
    summary: "exporte l'audit en JSONL sur la sortie standard",
    run: auditExportCommand,
  },
  {
    words: ['repo', 'create'],
    options: [
      'config',
      'name',
      'format',
      'distro',
      'codename',
      'arch',
      'channels',
      'components',
      'origin-label',
      'allowed-names',
      'private',
      'key-algorithm',
    ],
    allowRoot: false,
    summary: 'crée un dépôt et fait générer sa clé par le signataire',
    run: repoCreateCommand,
  },
  { words: ['repo', 'list'], options: ['config'], allowRoot: false, summary: 'liste les dépôts', run: repoListCommand },
  {
    words: ['targets', 'list'],
    options: ['config'],
    allowRoot: false,
    summary: 'état des cibles de publication',
    run: targetsListCommand,
  },
  {
    words: ['targets', 'check'],
    options: ['config'],
    allowRoot: false,
    acceptsOperand: true,
    summary: 'vérifie une cible ou toutes (HTTP, dérive)',
    run: targetsCheckCommand,
  },
  {
    words: ['publish'],
    options: ['config', 'all', 'repo', 'channel', 'target'],
    allowRoot: false,
    summary: 'met en file la publication de canaux',
    run: publishCommand,
  },
  {
    words: ['token', 'create'],
    options: ['config', 'user', 'name', 'scopes', 'expires'],
    allowRoot: false,
    summary: "crée un jeton d'API (valeur affichée une seule fois)",
    run: tokenCreateCommand,
  },
  {
    words: ['token', 'list'],
    options: ['config', 'user'],
    allowRoot: false,
    summary: "liste les jetons d'API (sans leur valeur)",
    run: tokenListCommand,
  },
  {
    words: ['token', 'revoke'],
    options: ['config', 'id'],
    allowRoot: false,
    summary: "révoque un jeton d'API",
    run: tokenRevokeCommand,
  },
  {
    words: ['user', 'add'],
    options: ['config', 'name', 'display-name', 'email', 'password-file'],
    allowRoot: false,
    summary: 'crée un compte local, sans aucun rôle',
    run: userAddCommand,
  },
  {
    words: ['user', 'passwd'],
    options: ['config', 'name', 'password-file'],
    allowRoot: false,
    summary: "change le mot de passe d'un compte local",
    run: userPasswdCommand,
  },
  {
    words: ['user', 'disable'],
    options: ['config', 'name'],
    allowRoot: false,
    summary: 'désactive un compte et révoque ses accès',
    run: userDisableCommand,
  },
  {
    words: ['user', 'enable'],
    options: ['config', 'name'],
    allowRoot: false,
    summary: 'réactive un compte désactivé',
    run: userEnableCommand,
  },
  {
    words: ['user', 'release'],
    options: ['config', 'name'],
    allowRoot: false,
    summary: "atteste qu'aucun admin ne tient plus un compte",
    run: userReleaseCommand,
  },
  {
    words: ['user', 'list'],
    options: ['config'],
    allowRoot: false,
    summary: 'liste les comptes et leurs rôles',
    run: userListCommand,
  },
];

const OPTIONS = {
  config: { type: 'string' },
  'non-interactive': { type: 'boolean' },
  'admin-password-file': { type: 'string' },
  'admin-username': { type: 'string' },
  anchor: { type: 'string' },
  'trusted-fingerprint': { type: 'string' },
  out: { type: 'string' },
  name: { type: 'string' },
  'display-name': { type: 'string' },
  email: { type: 'string' },
  'password-file': { type: 'string' },
  format: { type: 'string' },
  distro: { type: 'string' },
  codename: { type: 'string' },
  arch: { type: 'string' },
  channels: { type: 'string' },
  components: { type: 'string' },
  'origin-label': { type: 'string' },
  'allowed-names': { type: 'string' },
  private: { type: 'boolean' },
  'key-algorithm': { type: 'string' },
  user: { type: 'string' },
  scopes: { type: 'string' },
  expires: { type: 'string' },
  id: { type: 'string' },
  all: { type: 'boolean' },
  repo: { type: 'string' },
  channel: { type: 'string' },
  target: { type: 'string' },
  help: { type: 'boolean', short: 'h' },
  version: { type: 'boolean' },
} as const;

// Erreurs de configuration ou d'installation : code 78, inutile de relancer (RestartPreventExitStatus).
// Une base plus récente que le programme ou une migration modifiée ne se corrige pas en relançant.
const CONFIG_ERROR = /^(CONFIG_|PATH_|NOT_INITIALIZED$|SECRET_FILE_|MASTER_KEY_|DB_TOO_NEW$|DB_MIGRATION_MISMATCH$)/;

function usage(): string {
  const lines = COMMANDS.map((command) => `  lockmaster ${command.words.join(' ').padEnd(20)} ${command.summary}`);
  return `Usage : lockmaster <commande> [--config <fichier>]\n\n${lines.join('\n')}\n`;
}

function usageError(runtime: CliRuntime, message: string): number {
  runtime.stderr.write(`${message}\n\n${usage()}`);
  return EXIT.USAGE;
}

/** Commande dont les mots ouvrent la ligne ; un argument de plus n'est admis que si elle l'accepte. */
function findCommand(positionals: readonly string[]): Command | undefined {
  return COMMANDS.find((command) => {
    const head = positionals.slice(0, command.words.length).join(' ');
    if (head !== command.words.join(' ')) return false;
    const extra = positionals.length - command.words.length;
    if (extra === 0) return true;
    return extra === 1 && command.acceptsOperand === true;
  });
}

export async function runCli(argv: readonly string[], runtime: CliRuntime): Promise<number> {
  let parsed: ReturnType<typeof parseArgs<{ options: typeof OPTIONS; allowPositionals: true }>>;
  try {
    parsed = parseArgs({ args: [...argv], options: OPTIONS, allowPositionals: true, strict: true });
  } catch (error) {
    return usageError(runtime, (error as Error).message);
  }
  const { values, positionals } = parsed;
  if (values.version || values.help) {
    runtime.stdout.write(values.version ? `${packageJson.version}\n` : usage());
    return EXIT.OK;
  }
  const command = findCommand(positionals);
  if (!command) return usageError(runtime, `commande inconnue : « ${positionals.join(' ')} »`);
  const operand = positionals[command.words.length];
  const extra = Object.keys(values).filter((name) => !command.options.includes(name));
  if (extra.length > 0)
    return usageError(runtime, `option non prise en charge par cette commande : --${extra.join(', --')}`);
  if (runtime.uid === 0 && !command.allowRoot) {
    runtime.stderr.write("refus de s'exécuter en root : lancer sous le compte lockmaster (seul init accepte root)\n");
    return EXIT.NO_PERMISSION;
  }
  try {
    const ctx: CommandContext = { runtime, options: values };
    if (operand !== undefined) ctx.operand = operand;
    return await command.run(ctx);
  } catch (error) {
    if (!(error instanceof LockmasterError)) {
      // Sortie d'erreur destinée à l'opérateur (journald), jamais à un client HTTP : la cause
      // (EADDRINUSE, EACCES...) est nécessaire au diagnostic d'une boucle de redémarrage.
      const code = (error as NodeJS.ErrnoException).code;
      runtime.stderr.write(`erreur inattendue${code ? ` (${code})` : ''} : ${(error as Error).message}\n`);
      return EXIT.SOFTWARE;
    }
    if (error.code === 'CLI_USAGE') return usageError(runtime, error.message);
    runtime.stderr.write(`${error.message}\n`);
    return CONFIG_ERROR.test(error.code) ? EXIT.CONFIG : EXIT.FAILURE;
  }
}

export function processRuntime(): CliRuntime {
  return { env: process.env, uid: process.getuid?.() ?? -1, stdout: process.stdout, stderr: process.stderr };
}
