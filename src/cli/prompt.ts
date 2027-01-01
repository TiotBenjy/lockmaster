import { StringDecoder } from 'node:string_decoder';
import { MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH, passwordProblem } from '#auth/password-policy.js';
import { readSecretFile, type SecretFileOptions } from '#config/secret-file.js';
import { LockmasterError } from '#domain/errors.js';
import type { Output } from './context.js';

// Mot de passe de l'admin de secours pour `lockmaster init` (docs/02 §3.4, ADR-0010 §4), et d'un compte pour
// `lockmaster user add|passwd` : lu dans un fichier secret (contrôles de readSecretFile) ou saisi deux fois sur un terminal
// sans écho. Jamais par argument de ligne de commande (visible dans la liste des processus) ni par
// variable d'environnement (héritée, lisible dans /proc) : aucune de ces voies n'est lue ici. Le mot de
// passe n'apparaît dans aucun message ni journal. Entrée et sortie injectées (tests).

export const MIN_ADMIN_PASSWORD_LENGTH = MIN_PASSWORD_LENGTH;
export const MAX_ADMIN_PASSWORD_LENGTH = MAX_PASSWORD_LENGTH;
const MAX_ATTEMPTS = 3;
const INIT_PROMPT = "Mot de passe de l'administrateur de secours : ";
const INIT_FILE_OPTION = '--admin-password-file';

/** Terminal capable d'une saisie sans écho. */
export interface HiddenInput {
  readonly isTTY: boolean;
  /** Écrit l'invite puis lit une ligne sans l'afficher ; rejette ADMIN_PASSWORD_CANCELLED sur Ctrl-C. */
  readHidden(prompt: string): Promise<string>;
}

export interface AdminPasswordSource {
  /** --admin-password-file, ou l'option nommée par `fileOption`. */
  file?: string;
  nonInteractive: boolean;
  secretFile?: SecretFileOptions;
  /** Option citée dans les messages ; --admin-password-file par défaut. */
  fileOption?: string;
  /** Invite de la première saisie ; celle de l'admin de secours par défaut. */
  prompt?: string;
}

export interface PromptIo {
  terminal: HiddenInput;
  /** Messages destinés à l'opérateur (invites refusées) ; jamais le mot de passe. */
  output: Output;
  /** Lecture du fichier secret ; readSecretFile par défaut (tests : tampon observé). */
  readSecret?: (path: string, options?: SecretFileOptions) => Buffer;
}

/** Longueur (en points de code) et caractères ; le message ne cite jamais le mot de passe. */
export function checkAdminPassword(password: string): void {
  switch (passwordProblem(password)) {
    case 'too_long':
      throw new LockmasterError(
        'ADMIN_PASSWORD_INVALID',
        `mot de passe trop long (au plus ${MAX_ADMIN_PASSWORD_LENGTH} caractères)`,
      );
    case 'control_character':
      throw new LockmasterError(
        'ADMIN_PASSWORD_INVALID',
        'mot de passe avec un caractère de contrôle (saut de ligne, tabulation...)',
      );
    case 'too_short':
      throw new LockmasterError(
        'ADMIN_PASSWORD_WEAK',
        `mot de passe trop court (au moins ${MIN_ADMIN_PASSWORD_LENGTH} caractères)`,
      );
    case null:
  }
}

/**
 * Contenu d'un fichier de mot de passe : UTF-8 strict, un seul saut de ligne final retiré. Le tampon lu
 * est effacé dans tous les cas (la chaîne rendue, elle, ne peut pas l'être en JavaScript).
 */
function decodePasswordFile(bytes: Buffer): string {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes).replace(/\r?\n$/, '');
  } catch {
    throw new LockmasterError('ADMIN_PASSWORD_INVALID', 'fichier de mot de passe administrateur : UTF-8 invalide');
  } finally {
    bytes.fill(0);
  }
}

async function promptTwice(io: PromptIo, prompt: string): Promise<string> {
  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
    const password = await io.terminal.readHidden(prompt);
    try {
      checkAdminPassword(password);
    } catch (error) {
      io.output.write(`${(error as Error).message}\n`);
      continue;
    }
    if ((await io.terminal.readHidden('Confirmation du mot de passe : ')) === password) return password;
    io.output.write('les deux saisies diffèrent\n');
  }
  throw new LockmasterError('ADMIN_PASSWORD_ATTEMPTS', `mot de passe administrateur : ${MAX_ATTEMPTS} essais manqués`);
}

/** Mot de passe de l'admin de secours, vérifié par checkAdminPassword. */
export async function readAdminPassword(source: AdminPasswordSource, io: PromptIo): Promise<string> {
  if (source.file !== undefined) {
    const read = io.readSecret ?? readSecretFile;
    const password = decodePasswordFile(read(source.file, source.secretFile));
    checkAdminPassword(password);
    return password;
  }
  const fileOption = source.fileOption ?? INIT_FILE_OPTION;
  if (source.nonInteractive) {
    throw new LockmasterError('ADMIN_PASSWORD_REQUIRED', `--non-interactive exige ${fileOption} <fichier>`);
  }
  if (!io.terminal.isTTY) {
    throw new LockmasterError(
      'ADMIN_PASSWORD_NO_TTY',
      `pas de terminal pour saisir le mot de passe : utiliser ${fileOption} <fichier>`,
    );
  }
  return promptTwice(io, source.prompt ?? INIT_PROMPT);
}

const ESC = 0x1b;
/** Position dans une séquence d'échappement : hors séquence, après ESC, dans CSI (`ESC [`), dans SS3 (`ESC O`). */
export type EscapeState = 'none' | 'start' | 'csi' | 'ss3';

/** Saisie en cours ; la séquence d'échappement peut être coupée entre deux paquets du terminal. */
export interface KeyState {
  text: string;
  sequence: EscapeState;
}

export type KeyResult = { kind: 'more'; state: KeyState } | { kind: 'done'; text: string } | { kind: 'cancel' };

/**
 * Nouvel état si le caractère appartient à la séquence d'échappement en cours (flèches, touches de
 * fonction), `undefined` s'il la termine sans en faire partie : il est alors traité comme une touche.
 * - Un contrôle C0 termine toute séquence et garde son effet (ECMA-48) : Ctrl-C, Ctrl-D et Entrée
 *   reçus après un Échap seul ne sont pas avalés. DEL (Retour arrière) est traité de même.
 * - Après ESC, seuls `[` (CSI) et `O` (SS3) ouvrent une séquence ; toute autre touche suit un Échap
 *   seul et compte dans le mot de passe (Alt+touche, qui envoie ESC puis la touche, la compte aussi).
 *   Un Échap seul suivi de `[` ou `O` reste lu comme le début d'une séquence : la séquence pouvant
 *   être coupée entre deux paquets, les deux cas ne se distinguent pas.
 */
function escapeStep(state: EscapeState, code: number, char: string): EscapeState | undefined {
  if (code < 0x20 || code === 0x7f) return undefined;
  if (state === 'start') {
    if (char === '[') return 'csi';
    return char === 'O' ? 'ss3' : undefined;
  }
  // CSI : paramètres puis un octet final entre 0x40 et 0x7e ; SS3 : un seul caractère.
  if (state === 'csi' && (code < 0x40 || code > 0x7e)) return 'csi';
  return 'none';
}

/**
 * Touches reçues en mode brut : Entrée termine, Ctrl-C et Ctrl-D annulent, retour arrière efface un
 * point de code, Ctrl-U vide la ligne ; séquences d'échappement et autres contrôles ignorés. Au-delà de
 * MAX_ADMIN_PASSWORD_LENGTH + 1 unités, rien n'est ajouté (checkAdminPassword refusera).
 */
export function applyKeys(state: KeyState, chunk: string): KeyResult {
  let current = state.text;
  let sequence = state.sequence;
  for (const char of chunk) {
    const code = char.codePointAt(0) ?? 0;
    if (sequence !== 'none') {
      const next = escapeStep(sequence, code, char);
      sequence = next ?? 'none';
      if (next !== undefined) continue;
    }
    if (char === '\r' || char === '\n') {
      return { kind: 'done', text: current };
    } else if (code === 0x03 || code === 0x04) {
      return { kind: 'cancel' };
    } else if (code === 0x7f || code === 0x08) {
      current = [...current].slice(0, -1).join('');
    } else if (code === 0x15) {
      current = '';
    } else if (code === ESC) {
      sequence = 'start';
    } else if (!/\p{Cc}/u.test(char) && current.length <= MAX_ADMIN_PASSWORD_LENGTH) {
      current += char;
    }
  }
  return { kind: 'more', state: { text: current, sequence } };
}

/** Flux d'entrée d'un terminal (process.stdin). */
export interface RawInput {
  readonly isTTY?: boolean | undefined;
  setRawMode?: ((mode: boolean) => unknown) | undefined;
  on(event: 'data', listener: (chunk: Buffer | string) => void): unknown;
  on(event: 'end', listener: () => void): unknown;
  off(event: 'data', listener: (chunk: Buffer | string) => void): unknown;
  off(event: 'end', listener: () => void): unknown;
  resume(): unknown;
  pause(): unknown;
}

/** Saisie sans écho sur un terminal : mode brut pendant la lecture, rétabli dans tous les cas. */
export function ttyHiddenInput(input: RawInput, output: Output): HiddenInput {
  return {
    isTTY: input.isTTY === true && typeof input.setRawMode === 'function',
    readHidden(prompt) {
      output.write(prompt);
      return new Promise((resolve, reject) => {
        // Caractère UTF-8 et séquence d'échappement peuvent tous deux être coupés entre deux paquets.
        const decoder = new StringDecoder('utf8');
        let state: KeyState = { text: '', sequence: 'none' };
        const finish = () => {
          input.off('data', onData);
          input.off('end', onEnd);
          input.setRawMode?.(false);
          input.pause();
          output.write('\n');
        };
        const cancel = () => {
          finish();
          reject(new LockmasterError('ADMIN_PASSWORD_CANCELLED', 'saisie du mot de passe interrompue'));
        };
        const onData = (chunk: Buffer | string) => {
          const text = typeof chunk === 'string' ? chunk : decoder.write(chunk);
          // Le paquet décodé n'est plus utile : effacé comme le tampon du fichier de mot de passe.
          if (typeof chunk !== 'string') chunk.fill(0);
          const result = applyKeys(state, text);
          if (result.kind === 'more') {
            state = result.state;
          } else if (result.kind === 'done') {
            finish();
            resolve(result.text);
          } else {
            cancel();
          }
        };
        const onEnd = () => cancel();
        input.setRawMode?.(true);
        input.on('data', onData);
        input.on('end', onEnd);
        input.resume();
      });
    },
  };
}

/** Terminal du processus : lecture sur stdin, invites sur stderr. */
export function processTerminal(): HiddenInput {
  return ttyHiddenInput(process.stdin, process.stderr);
}
