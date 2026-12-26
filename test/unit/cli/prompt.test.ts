import { EventEmitter } from 'node:events';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  applyKeys,
  checkAdminPassword,
  type HiddenInput,
  type KeyState,
  readAdminPassword,
  ttyHiddenInput,
} from '../../../src/cli/prompt.js';

// Saisie du mot de passe de l'admin de secours (`lockmaster init`) : fichier secret contrôlé
// (--admin-password-file) ou terminal sans écho avec double saisie ; jamais d'argument ni de variable
// d'environnement ; le mot de passe n'apparaît dans aucun message.

const GOOD = 'un mot de passe solide';
let dir: string;
let stderr: string;
const output = { write: (text: string) => (stderr += text) };

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'lockmaster-prompt-'));
  stderr = '';
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

function secretFile(content: string | Buffer, mode = 0o600): string {
  const path = join(dir, 'admin_password');
  writeFileSync(path, content, { mode });
  chmodSync(path, mode);
  return path;
}

/** Terminal de test : rend les réponses dans l'ordre et garde les invites. */
function terminal(answers: string[], isTTY = true): HiddenInput & { prompts: string[] } {
  const prompts: string[] = [];
  return {
    isTTY,
    prompts,
    readHidden: async (prompt) => {
      prompts.push(prompt);
      const answer = answers.shift();
      if (answer === undefined) throw new Error('plus de réponse');
      return answer;
    },
  };
}

const noTerminal = terminal([], false);

describe('checkAdminPassword', () => {
  it('au moins 12 caractères (points de code), au plus 1024, sans caractère de contrôle', () => {
    expect(() => checkAdminPassword('a'.repeat(12))).not.toThrow();
    expect(() => checkAdminPassword('\u{1F511}'.repeat(12))).not.toThrow();
    expect(() => checkAdminPassword('a'.repeat(11))).toThrow(expect.objectContaining({ code: 'ADMIN_PASSWORD_WEAK' }));
    expect(() => checkAdminPassword('\u{1F511}'.repeat(6))).toThrow(
      expect.objectContaining({ code: 'ADMIN_PASSWORD_WEAK' }),
    );
    for (const password of ['a'.repeat(1025), `${GOOD}\n`, `${GOOD}\r`, `${GOOD}\u0000x`, `\t${GOOD}`]) {
      expect(() => checkAdminPassword(password), JSON.stringify(password)).toThrow(
        expect.objectContaining({ code: 'ADMIN_PASSWORD_INVALID' }),
      );
    }
  });

  it('le message de refus ne contient jamais le mot de passe', () => {
    for (const password of ['secret-court', `${GOOD}\u0007`]) {
      try {
        checkAdminPassword(password);
        expect.unreachable();
      } catch (error) {
        expect((error as Error).message).not.toContain(password.slice(0, 6));
      }
    }
  });
});

describe('readAdminPassword : fichier (--admin-password-file)', () => {
  it('lit le fichier, retire un seul saut de ligne final (LF ou CRLF)', async () => {
    for (const content of [GOOD, `${GOOD}\n`, `${GOOD}\r\n`]) {
      const file = secretFile(content);
      expect(await readAdminPassword({ file, nonInteractive: true }, { terminal: noTerminal, output })).toBe(GOOD);
    }
  });

  it('efface le tampon lu dans le fichier, après succès comme après refus', async () => {
    for (const [content, valid] of [
      [`${GOOD}\n`, true],
      ['court', false],
      [`${GOOD}\u0007`, false],
    ] as const) {
      let read: Buffer | undefined;
      const readSecret = (path: string) => {
        read = Buffer.from(content);
        expect(path).toBe('/run/secrets/admin_password');
        return read;
      };
      const attempt = readAdminPassword(
        { file: '/run/secrets/admin_password', nonInteractive: true },
        { terminal: noTerminal, output, readSecret },
      );
      if (valid) await expect(attempt).resolves.toBe(GOOD);
      else await expect(attempt).rejects.toBeInstanceOf(Error);
      expect(read?.length, content).toBeGreaterThan(0);
      expect(
        read?.every((byte) => byte === 0),
        content,
      ).toBe(true);
    }
    const invalid = Buffer.from([0x61, 0xff, 0x62]);
    await expect(
      readAdminPassword(
        { file: '/run/secrets/admin_password', nonInteractive: true },
        { terminal: noTerminal, output, readSecret: () => invalid },
      ),
    ).rejects.toMatchObject({ code: 'ADMIN_PASSWORD_INVALID' });
    expect(invalid.every((byte) => byte === 0)).toBe(true);
  });

  it("le fichier l'emporte sur le terminal : aucune invite", async () => {
    const tty = terminal([]);
    const file = secretFile(GOOD);
    expect(await readAdminPassword({ file, nonInteractive: false }, { terminal: tty, output })).toBe(GOOD);
    expect(tty.prompts).toEqual([]);
  });

  it('contrôles des fichiers secrets : refus si lisible par others ou modifiable par le groupe', async () => {
    for (const mode of [0o604, 0o620]) {
      const file = secretFile(GOOD, mode);
      await expect(
        readAdminPassword({ file, nonInteractive: true }, { terminal: noTerminal, output }),
      ).rejects.toMatchObject({ code: 'SECRET_FILE_PERMISSIONS' });
    }
  });

  it('refuse un fichier trop court, en UTF-8 invalide, sur deux lignes ou vide, sans citer son contenu', async () => {
    const cases: Array<[string | Buffer, string]> = [
      ['court\n', 'ADMIN_PASSWORD_WEAK'],
      ['', 'ADMIN_PASSWORD_WEAK'],
      [Buffer.concat([Buffer.from(GOOD), Buffer.from([0xff, 0xfe])]), 'ADMIN_PASSWORD_INVALID'],
      [`${GOOD}\n${GOOD}\n`, 'ADMIN_PASSWORD_INVALID'],
      [`${GOOD}\n\n`, 'ADMIN_PASSWORD_INVALID'],
    ];
    for (const [content, code] of cases) {
      const file = secretFile(content);
      const attempt = readAdminPassword({ file, nonInteractive: true }, { terminal: noTerminal, output });
      await expect(attempt, JSON.stringify(content.toString())).rejects.toMatchObject({ code });
      await attempt.catch((error: Error) => expect(error.message).not.toContain('solide'));
    }
  });
});

describe('readAdminPassword : sans fichier', () => {
  it("--non-interactive sans fichier : refus, même si une variable d'environnement porte un mot de passe", async () => {
    process.env['LOCKMASTER_ADMIN_PASSWORD'] = GOOD;
    try {
      await expect(
        readAdminPassword({ nonInteractive: true }, { terminal: terminal([GOOD, GOOD]), output }),
      ).rejects.toMatchObject({ code: 'ADMIN_PASSWORD_REQUIRED' });
    } finally {
      delete process.env['LOCKMASTER_ADMIN_PASSWORD'];
    }
  });

  it("sans terminal : refus (pas de lecture d'un mot de passe sur une entrée redirigée)", async () => {
    await expect(readAdminPassword({ nonInteractive: false }, { terminal: noTerminal, output })).rejects.toMatchObject({
      code: 'ADMIN_PASSWORD_NO_TTY',
    });
  });

  it('terminal : double saisie, nouvel essai après un refus ou deux saisies différentes', async () => {
    const tty = terminal(['xyzzy-42', GOOD, 'autre chose encore', GOOD, GOOD]);
    expect(await readAdminPassword({ nonInteractive: false }, { terminal: tty, output })).toBe(GOOD);
    expect(tty.prompts).toHaveLength(5);
    expect(stderr).toMatch(/au moins 12/);
    expect(stderr).toMatch(/diffèrent/);
    for (const secret of [GOOD, 'xyzzy-42', 'autre chose encore']) expect(stderr).not.toContain(secret);
  });

  it('terminal : trois essais au plus', async () => {
    const tty = terminal(['court', GOOD, 'différent du premier', GOOD, 'encore différent']);
    await expect(readAdminPassword({ nonInteractive: false }, { terminal: tty, output })).rejects.toMatchObject({
      code: 'ADMIN_PASSWORD_ATTEMPTS',
    });
    expect(tty.prompts).toHaveLength(5);
  });
});

describe('applyKeys (terminal en mode brut)', () => {
  const typed = (text: string): KeyState => ({ text, sequence: 'none' });
  const more = (text: string) => ({ kind: 'more', state: typed(text) });

  it('Entrée termine ; effacement par point de code ; Ctrl-U vide la ligne', () => {
    expect(applyKeys(typed(''), 'abc')).toEqual(more('abc'));
    expect(applyKeys(typed('abc'), '\x7f\bd\r')).toEqual({ kind: 'done', text: 'ad' });
    expect(applyKeys(typed('a\u{1F511}'), '\x7f')).toEqual(more('a'));
    expect(applyKeys(typed(''), '\x7f')).toEqual(more(''));
    expect(applyKeys(typed('abc'), '\x15xy\n')).toEqual({ kind: 'done', text: 'xy' });
  });

  it("Ctrl-C et Ctrl-D annulent ; séquences d'échappement et autres contrôles ignorés", () => {
    expect(applyKeys(typed('abc'), '\x03')).toEqual({ kind: 'cancel' });
    expect(applyKeys(typed('abc'), '\x04')).toEqual({ kind: 'cancel' });
    expect(applyKeys(typed('a'), '\x1b[A\x1b[3~\x1bOPb\x00\tc')).toEqual(more('abc'));
  });

  it("séquence d'échappement coupée entre deux paquets : rien n'est ajouté", () => {
    for (const [head, tail] of [
      ['\x1b', '[A'],
      ['\x1b[', 'A'],
      ['\x1b[3', '~'],
      ['\x1b', 'OP'],
      ['\x1bO', 'P'],
    ]) {
      const first = applyKeys(typed('a'), head ?? '');
      expect(first.kind, JSON.stringify(head)).toBe('more');
      if (first.kind !== 'more') continue;
      expect(applyKeys(first.state, `${tail}b`), JSON.stringify([head, tail])).toEqual(more('ab'));
    }
  });

  it('un contrôle C0 termine la séquence en cours et garde son effet (ECMA-48), même entre deux paquets', () => {
    for (const [head, tail, expected] of [
      ['\x1b', '\x03', { kind: 'cancel' }],
      ['\x1b[', '\x03', { kind: 'cancel' }],
      ['\x1bO', '\x03', { kind: 'cancel' }],
      ['\x1b', '\x04', { kind: 'cancel' }],
      ['\x1b[1', '\x04', { kind: 'cancel' }],
      ['\x1b[', '\r', { kind: 'done', text: 'a' }],
      ['\x1b', '\n', { kind: 'done', text: 'a' }],
      ['\x1bO', '\r', { kind: 'done', text: 'a' }],
      ['\x1b[', '\x7f', more('')],
      ['\x1b', '\x15', more('')],
    ] as const) {
      const first = applyKeys(typed('a'), head);
      expect(first.kind, JSON.stringify(head)).toBe('more');
      if (first.kind !== 'more') continue;
      expect(applyKeys(first.state, tail), JSON.stringify([head, tail])).toEqual(expected);
    }
    expect(applyKeys(typed('a'), '\x1b[\x03')).toEqual({ kind: 'cancel' });
    expect(applyKeys(typed('a'), '\x1b\x1b[Ab')).toEqual(more('ab'));
  });

  it("Échap seul puis une touche autre que « [ » ou « O » : la touche n'est pas avalée", () => {
    const first = applyKeys(typed(''), '\x1b');
    expect(first.kind).toBe('more');
    if (first.kind !== 'more') return;
    expect(applyKeys(first.state, 'ab')).toEqual(more('ab'));
    expect(applyKeys(typed('a'), '\x1bxy')).toEqual(more('axy'));
  });

  it('borne la longueur conservée (au-delà, la vérification refusera)', () => {
    const result = applyKeys(typed(''), 'x'.repeat(10_000));
    expect(result.kind === 'more' && result.state.text.length).toBe(1025);
  });
});

class FakeTty extends EventEmitter {
  isTTY = true;
  rawModes: boolean[] = [];
  paused = true;
  setRawMode(mode: boolean): this {
    this.rawModes.push(mode);
    return this;
  }
  resume(): this {
    this.paused = false;
    return this;
  }
  pause(): this {
    this.paused = true;
    return this;
  }
}

describe('ttyHiddenInput', () => {
  it('mode brut pendant la saisie puis rétabli, invite écrite, mot de passe jamais écrit', async () => {
    const tty = new FakeTty();
    const input = ttyHiddenInput(tty, output);
    expect(input.isTTY).toBe(true);
    const pending = input.readHidden('Mot de passe : ');
    tty.emit('data', Buffer.from(GOOD.slice(0, 5)));
    // Caractère UTF-8 coupé entre deux paquets.
    const key = Buffer.from('\u00e9');
    tty.emit('data', key.subarray(0, 1));
    tty.emit('data', Buffer.concat([key.subarray(1), Buffer.from('\r')]));
    expect(await pending).toBe(`${GOOD.slice(0, 5)}\u00e9`);
    expect(tty.rawModes).toEqual([true, false]);
    expect(tty.paused).toBe(true);
    expect(tty.listenerCount('data')).toBe(0);
    expect(stderr).toBe('Mot de passe : \n');
  });

  it("flèche reçue en deux paquets (ESC puis « [A ») : rien n'est ajouté au mot de passe", async () => {
    const tty = new FakeTty();
    const pending = ttyHiddenInput(tty, output).readHidden('? ');
    tty.emit('data', 'a\x1b');
    tty.emit('data', '[A');
    tty.emit('data', 'b\r');
    expect(await pending).toBe('ab');
  });

  it('paquets lus sur le terminal remplis de zéros après décodage (comme le tampon du fichier)', async () => {
    const tty = new FakeTty();
    const pending = ttyHiddenInput(tty, output).readHidden('? ');
    const chunks = [Buffer.from('mot-'), Buffer.from('de-passe\r')];
    for (const chunk of chunks) tty.emit('data', chunk);
    expect(await pending).toBe('mot-de-passe');
    for (const chunk of chunks) expect(chunk.every((byte) => byte === 0)).toBe(true);
  });

  it('Échap seul puis Ctrl-C dans un autre paquet : saisie annulée', async () => {
    const tty = new FakeTty();
    const pending = ttyHiddenInput(tty, output).readHidden('? ');
    tty.emit('data', 'a\x1b');
    tty.emit('data', '\x03');
    await expect(pending).rejects.toMatchObject({ code: 'ADMIN_PASSWORD_CANCELLED' });
    expect(tty.rawModes).toEqual([true, false]);
  });

  it('Ctrl-C ou fin du flux : saisie annulée, terminal rétabli', async () => {
    for (const stop of [(tty: FakeTty) => tty.emit('data', '\x03'), (tty: FakeTty) => tty.emit('end')]) {
      const tty = new FakeTty();
      const pending = ttyHiddenInput(tty, output).readHidden('? ');
      tty.emit('data', 'abc');
      stop(tty);
      await expect(pending).rejects.toMatchObject({ code: 'ADMIN_PASSWORD_CANCELLED' });
      expect(tty.rawModes).toEqual([true, false]);
      expect(tty.listenerCount('data') + tty.listenerCount('end')).toBe(0);
    }
  });

  it('pas un terminal (ou sans mode brut) : isTTY faux', () => {
    const piped = new FakeTty();
    piped.isTTY = false;
    expect(ttyHiddenInput(piped, output).isTTY).toBe(false);
    const noRaw = Object.assign(new EventEmitter(), { isTTY: true, resume: () => noRaw, pause: () => noRaw });
    expect(ttyHiddenInput(noRaw, output).isTTY).toBe(false);
  });
});
