import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  AUDIT_GENESIS,
  auditHash,
  canonicalDetails,
  checkpointDue,
  checkpointPayload,
  validateAuditEvent,
} from '#domain/audit.js';
import { parseRequest } from '#domain/signer-protocol.js';
import { prepareSignature } from '#signer/checks.js';
import type { KeyRecord } from '#signer/keystore.js';

// Audit chaîné de l'application (docs/05, SEC-21) : règles pures, recalculables par un tiers depuis
// l'export. Les vecteurs ont été calculés hors du code (printf | sha256sum).

const codeOf = (fn: () => unknown): string => {
  try {
    fn();
    return 'aucune erreur';
  } catch (error) {
    return (error as { code?: string }).code ?? `erreur sans code : ${(error as Error).message}`;
  }
};

const ACCOUNT = '01J0000000000000000000000A';
const H1 = '728729b47b8df5b8cf4bb20a60e177af96cb02b9feedc8e7ed4f177f518b21e0';

describe('auditHash', () => {
  it('reproduit les vecteurs calculés hors du code', () => {
    expect(AUDIT_GENESIS).toBe('0'.repeat(64));
    const first = {
      prevHash: AUDIT_GENESIS,
      seq: 1,
      at: 1_800_000_000_000,
      actor: 'system',
      ip: null,
      action: 'system.init',
      target: null,
      details: '{}',
    };
    expect(auditHash(first)).toBe(H1);
    expect(
      auditHash({
        prevHash: H1,
        seq: 2,
        at: 1_800_000_000_500,
        actor: 'cli:root',
        ip: '192.0.2.7',
        action: 'key.generate',
        target: '01JKEY000000000000000AUDIT',
        details: canonicalDetails({ purpose: 'audit', fingerprint: 'abc' }),
      }),
    ).toBe('6e3ce22dc9b629fad14c8eca1a7ea8b0d96fe4669de294bc49db03c266e4a58c');
  });

  it('change dès que le moindre champ ou le hachage précédent change', () => {
    const base = {
      prevHash: AUDIT_GENESIS,
      seq: 1,
      at: 0,
      actor: 'system',
      ip: null,
      action: 'a.b',
      target: null,
      details: '{}',
    };
    const variants = [
      { ...base, prevHash: H1 },
      { ...base, seq: 2 },
      { ...base, at: 1 },
      { ...base, actor: 'cli:root' },
      { ...base, ip: '::1' },
      { ...base, action: 'a.c' },
      { ...base, target: 'x' },
      { ...base, details: '{"a":1}' },
    ];
    const hashes = new Set([base, ...variants].map(auditHash));
    expect(hashes.size).toBe(variants.length + 1);
  });
});

describe('canonicalDetails', () => {
  it("ne dépend pas de l'ordre des clés", () => {
    // Seuls les objets acceptés comptent ici : les refus ont leurs propres tests.
    const entries = fc
      .dictionary(
        fc.string({ minLength: 1, maxLength: 8 }),
        fc.oneof(fc.integer(), fc.string({ maxLength: 16 }), fc.boolean(), fc.constant(null)),
        { maxKeys: 12 },
      )
      .filter((value) => codeOf(() => canonicalDetails(value)) === 'aucune erreur');
    fc.assert(
      fc.property(entries, (value) => {
        const reversed = Object.fromEntries(Object.entries(value).reverse());
        expect(canonicalDetails(reversed)).toBe(canonicalDetails(value));
        expect(JSON.parse(canonicalDetails(value))).toEqual(value);
      }),
    );
  });

  it('trie les clés à tous les niveaux', () => {
    expect(canonicalDetails({ b: [{ d: 1, c: 2 }], a: null })).toBe('{"a":null,"b":[{"c":2,"d":1}]}');
  });

  it.each([
    ['password', { password: 'x' }],
    ['clé imbriquée', { user: { passwordHash: 'x' } }],
    ['dans un tableau', { list: [{ apiToken: 'x' }] }],
    ['casse quelconque', { ClientSecret: 'x' }],
    ['private', { privateKey: 'x' }],
    ['passphrase', { keyPassphrase: 'x' }],
    ['credential', { repoCredential: 'x' }],
    ['otp en mot isolé', { mfaOtp: '123456' }],
    ['totp', { totp_secret: 'x' }],
    ['totp seul', { totpStep: 1 }],
    ['recovery', { recoveryCodes: ['x'] }],
    ['htpasswd', { htpasswdLine: 'x' }],
    ['apikey', { apikey: 'x' }],
    ['api_key', { api_key: 'x' }],
    ['seed', { seed: 'x' }],
    ['seed en mot isolé', { rng_seed: 'x' }],
    ['session', { sessionId: 'x' }],
    ['session en minuscules collées', { sessionid: 'x' }],
    ['session_id', { session_id: 'x' }],
    ['cookie', { cookie: 'x' }],
    ['cookie dans un nom', { setCookie: 'x' }],
    ['csrf', { csrf: 'x' }],
    ['passwd', { passwd: 'x' }],
    ['pass_word', { pass_word: 'x' }],
    ['pwd', { pwd: 'x' }],
    ['pwd en mot isolé (camelCase)', { apiPwd: 'x' }],
    ['pwd en majuscules', { DB_PWD: 'x' }],
    ['pwd suivi de chiffres', { pwd2: 'x' }],
    ['otp après un sigle', { MFAOtp: '123456' }],
    ['authorization', { authorization: 'x' }],
    ['Authorization', { Authorization: 'x' }],
    ['bearer', { bearerValue: 'x' }],
    ['masterKey', { masterKey: 'x' }],
    ['master_key', { master_key: 'x' }],
    ['master-key', { 'master-key': 'x' }],
    ['api.key', { 'api.key': 'x' }],
    ['pleine chasse (NFKC)', { '\uFF50\uFF41\uFF53\uFF53\uFF57\uFF4F\uFF52\uFF44': 'x' }],
  ])('refuse une clé dont le nom évoque un secret : %s', (_label, value) => {
    expect(codeOf(() => canonicalDetails(value))).toBe('AUDIT_DETAILS_INVALID');
  });

  // Refus à tort assumés : un mot long se cherche partout dans le nom ; on renomme la clé.
  it.each(['sessionCount', 'cookieless', 'possession'])('refuse aussi « %s » (mot long dans le nom)', (key) => {
    expect(codeOf(() => canonicalDetails({ [key]: 1 }))).toBe('AUDIT_DETAILS_INVALID');
  });

  it.each([
    'tokenId',
    'token_id',
    'keyId',
    'key_id',
    'rootPath',
    'footprint',
    'exceeded',
    'compassion',
    'passage',
    'seedling',
    'spwdx',
  ])("accepte l'identifiant ou le mot ordinaire « %s »", (key) => {
    expect(() => canonicalDetails({ [key]: 'x' })).not.toThrow();
  });

  it.each([
    ['valeur', { note: 'lkm_AbCdEf' }],
    ['identifiant de jeton', { tokenId: 'lkm_AbCdEf' }],
    ['token_id', { token_id: 'lkm_AbCdEf' }],
    ['keyId', { keyId: 'lkm_AbCdEf' }],
    ['dans un tableau', { list: ['ok', { v: 'lkm_AbCdEf' }] }],
    ['dans une chaîne', { header: 'Bearer lkm_AbCdEf' }],
    ['nom de clé', { lkm_AbCdEf: true }],
  ])("refuse un jeton d'API (préfixe lkm_) : %s", (_label, value) => {
    expect(codeOf(() => canonicalDetails(value))).toBe('AUDIT_DETAILS_INVALID');
  });

  it.each([
    ['DEL', '\u007F'],
    ['C1 (U+0085)', '\u0085'],
    ['C1 (U+009B)', '\u009B'],
    ['nul', '\u0000'],
    ['saut de ligne', '\n'],
    ['U+202E', '\u202E'],
    ['U+200B', '\u200B'],
    ['demi-caractère isolé', '\uD800'],
  ])('refuse un nom de clé avec un caractère de contrôle, de format ou mal formé : %s', (_label, char) => {
    expect(codeOf(() => canonicalDetails({ [`a${char}b`]: 1 }))).toBe('AUDIT_DETAILS_INVALID');
    expect(codeOf(() => canonicalDetails({ n: { [`a${char}b`]: 1 } }))).toBe('AUDIT_DETAILS_INVALID');
  });

  it('refuse un nom de secret coupé par un caractère invisible', () => {
    expect(codeOf(() => canonicalDetails({ 'pass\u200Bword': 'x' }))).toBe('AUDIT_DETAILS_INVALID');
    expect(codeOf(() => canonicalDetails({ 'to\u00ADken': 'x' }))).toBe('AUDIT_DETAILS_INVALID');
  });

  it.each([
    ['U+202E', '\u202E'],
    ['U+200B', '\u200B'],
    ['U+FEFF', '\uFEFF'],
    ['DEL', '\u007F'],
    ['C1 (U+009B)', '\u009B'],
    ['nul', '\u0000'],
    ['échappement ANSI', '\u001B'],
  ])('refuse une valeur avec un caractère de format ou de contrôle invisible : %s', (_label, char) => {
    expect(codeOf(() => canonicalDetails({ v: `a${char}b` }))).toBe('AUDIT_DETAILS_INVALID');
    expect(codeOf(() => canonicalDetails({ v: ['ok', `a${char}b`] }))).toBe('AUDIT_DETAILS_INVALID');
  });

  // Invisibles hors Cf : U+034F (CGJ), U+FE00 (sélecteur de variante), U+3164 (remplissage hangul),
  // U+2028 (séparateur de ligne, laissé tel quel par JSON.stringify : coupe une ligne JSONL).
  it.each([
    ['U+034F', '\u034F'],
    ['U+FE00', '\uFE00'],
    ['U+3164', '\u3164'],
    ['U+2028', '\u2028'],
    ['U+2029', '\u2029'],
  ])('refuse un caractère invisible hors Cf dans un nom de clé et dans une valeur : %s', (_label, char) => {
    expect(codeOf(() => canonicalDetails({ [`a${char}b`]: 1 }))).toBe('AUDIT_DETAILS_INVALID');
    expect(codeOf(() => canonicalDetails({ v: `a${char}b` }))).toBe('AUDIT_DETAILS_INVALID');
    expect(codeOf(() => canonicalDetails({ v: [{ w: `a${char}b` }] }))).toBe('AUDIT_DETAILS_INVALID');
  });

  it("valide le texte stocké, pas une seconde lecture de l'objet", () => {
    let reads = 0;
    const details = {
      get x() {
        reads += 1;
        return reads === 1 ? { password: 'p' } : { ok: 1 };
      },
    };
    let stored = '';
    const code = codeOf(() => {
      stored = canonicalDetails(details);
    });
    expect(code === 'AUDIT_DETAILS_INVALID' || !stored.includes('password')).toBe(true);
  });

  it('ne recopie pas le nom de clé refusé dans le message', () => {
    const messageOf = (fn: () => unknown) => {
      try {
        fn();
        return '';
      } catch (error) {
        return (error as Error).message;
      }
    };
    expect(messageOf(() => canonicalDetails({ n: { myPasswordField: 'x' } }))).not.toContain('myPasswordField');
    expect(messageOf(() => canonicalDetails({ n: { myPasswordField: 'x' } }))).not.toBe('');
  });

  it.each([
    ['priv_key', { priv_key: 'x' }],
    ['privKey', { privKey: 'x' }],
    ['private-key', { 'private-key': 'x' }],
    ['otpauth', { otpauthUri: 'x' }],
    ['pass isolé', { pass: 'x' }],
    ['pass en camelCase', { dbPass: 'x' }],
    ['pass séparé', { pass_hint: 'x' }],
  ])('refuse les noms de secrets ajoutés : %s', (_label, value) => {
    expect(codeOf(() => canonicalDetails(value))).toBe('AUDIT_DETAILS_INVALID');
  });

  it.each(['passage', 'compass', 'bypass', 'passenger'])('accepte « %s » (pass non isolé)', (key) => {
    expect(() => canonicalDetails({ [key]: 'x' })).not.toThrow();
  });

  it.each([
    ['URI TOTP', { uri: 'otpauth://totp/lockmaster:alice?secret=JBSWY3DPEHPK3PXP' }],
    ['URI TOTP en majuscules', { uri: 'OTPAUTH://totp/x' }],
    ['clé PKCS#8', { pem: '-----BEGIN PRIVATE KEY-----\nMIIE' }],
    ['clé RSA', { v: ['ok', 'x -----BEGIN RSA PRIVATE KEY-----'] }],
    ['clé OpenPGP', { v: '-----BEGIN PGP PRIVATE KEY BLOCK-----' }],
    ['clé OpenSSH', { v: '-----BEGIN OPENSSH PRIVATE KEY-----' }],
  ])('refuse une valeur qui porte un secret reconnaissable : %s', (_label, value) => {
    expect(codeOf(() => canonicalDetails(value))).toBe('AUDIT_DETAILS_INVALID');
  });

  it('accepte une clé publique en valeur', () => {
    expect(() => canonicalDetails({ v: '-----BEGIN PGP PUBLIC KEY BLOCK-----' })).not.toThrow();
  });

  it('refuse un tableau creux', () => {
    const sparse: unknown[] = [];
    sparse[1] = 1;
    expect(codeOf(() => canonicalDetails({ a: sparse }))).toBe('AUDIT_DETAILS_INVALID');
  });

  it('accepte tabulation et sauts de ligne dans une valeur (échappés par JSON)', () => {
    expect(canonicalDetails({ v: 'a\tb\r\nc' })).toBe('{"v":"a\\tb\\r\\nc"}');
  });

  it('échappe en ASCII un demi-caractère isolé, garde les caractères valides en UTF-8', () => {
    expect(canonicalDetails({ v: 'x\uD800y' })).toBe('{"v":"x\\ud800y"}');
    expect(canonicalDetails({ v: '\u00e9\u{1F600}' })).toBe('{"v":"\u00e9\u{1F600}"}');
  });

  it('refuse une profondeur de plus de 8 niveaux, sans dépassement de pile', () => {
    let ok: Record<string, unknown> = { v: 1 };
    for (let level = 0; level < 7; level++) ok = { n: ok };
    expect(() => canonicalDetails(ok)).not.toThrow();
    expect(codeOf(() => canonicalDetails({ n: ok }))).toBe('AUDIT_DETAILS_INVALID');
    const deep = JSON.parse(`${'{"a":'.repeat(100_000)}1${'}'.repeat(100_000)}`);
    expect(codeOf(() => canonicalDetails(deep))).toBe('AUDIT_DETAILS_INVALID');
  });

  it('refuse plus de 16 Kio une fois canonique', () => {
    const fits = { text: 'x'.repeat(16 * 1024 - '{"text":""}'.length) };
    expect(Buffer.byteLength(canonicalDetails(fits))).toBe(16 * 1024);
    expect(codeOf(() => canonicalDetails({ text: `${fits.text}x` }))).toBe('AUDIT_DETAILS_INVALID');
    expect(codeOf(() => canonicalDetails({ text: 'é'.repeat(8 * 1024) }))).toBe('AUDIT_DETAILS_INVALID');
  });

  it.each([
    ['tableau', [1]],
    ['chaîne', 'x'],
    ['null', null],
    ['valeur non JSON', { n: Number.NaN }],
    ['objet non simple', { d: new Date(0) }],
  ])("refuse ce qui n'est pas un objet JSON simple : %s", (_label, value) => {
    expect(codeOf(() => canonicalDetails(value))).toBe('AUDIT_DETAILS_INVALID');
  });
});

describe('validateAuditEvent', () => {
  const event = {
    at: 1_800_000_000_000,
    actor: 'system',
    ip: null,
    action: 'package.upload',
    target: null,
    details: {},
  };

  // Acteur de jeton assemblé à l'exécution (pas de littéral pris pour un secret par un détecteur).
  const tokenActor = ['token', '01J0000000000000000000000B'].join(':');
  it.each(['system', 'cli:root', 'cli:lockmaster', tokenActor, ACCOUNT])("accepte l'acteur %s", (actor) => {
    expect(validateAuditEvent({ ...event, actor })).toBe('{}');
  });

  it.each(['', 'System', 'cli:', 'cli:Root', 'cli:a b', 'token:abc', 'token:', '01J000000000000000000000IL', 'admin'])(
    "refuse l'acteur « %s »",
    (actor) => {
      expect(codeOf(() => validateAuditEvent({ ...event, actor }))).toBe('AUDIT_EVENT_INVALID');
    },
  );

  it.each(['package.upload', 'decision.human', 'key.rotate', 'settings.update_value', 'a.b.c-d'])(
    "accepte l'action %s",
    (action) => {
      expect(() => validateAuditEvent({ ...event, action })).not.toThrow();
    },
  );

  it.each(['', 'package', 'Package.upload', 'package.', '.upload', 'package..upload', 'package.up load', 'a1.b'])(
    "refuse l'action « %s »",
    (action) => {
      expect(codeOf(() => validateAuditEvent({ ...event, action }))).toBe('AUDIT_EVENT_INVALID');
    },
  );

  it.each([
    ['horodatage négatif', { at: -1 }],
    ['horodatage non entier', { at: 1.5 }],
    ['adresse IP invalide', { ip: '10.0.0.1; DROP' }],
    ['adresse IP trop longue', { ip: '1'.repeat(46) }],
    ['cible avec caractère de contrôle', { target: 'a\nb' }],
    ['cible avec demi-caractère isolé', { target: '\uD800' }],
    ['cible avec demi-caractère isolé au milieu', { target: 'x\uD800y' }],
    ['cible avec caractère de format (U+202E)', { target: 'a\u202Eb' }],
    ['cible avec caractère de format (U+200B)', { target: 'a\u200Bb' }],
    ['acteur avec caractère de format', { actor: 'system\u200D' }],
    ['action avec demi-caractère isolé', { action: 'a.b\uDC00' }],
    ['adresse IP avec caractère de format', { ip: '::1\uFEFF' }],
    ['cible trop longue', { target: 'x'.repeat(257) }],
    ["cible qui est un jeton d'API", { target: 'lkm_AbCdEf' }],
    ["cible qui contient un jeton d'API", { target: 'jeton lkm_AbCdEf' }],
    ['cible avec U+034F', { target: 'a\u034Fb' }],
    ['cible avec U+FE00', { target: 'a\uFE00b' }],
    ['cible avec U+3164', { target: 'a\u3164b' }],
    ['cible avec U+2028', { target: 'a\u2028b' }],
    ['acteur avec U+2028', { actor: 'system\u2028' }],
    ['acteur avec U+3164', { actor: 'cli:root\u3164' }],
    ['cible avec une URI TOTP', { target: 'otpauth://totp/x' }],
    ['cible avec une clé privée', { target: '-----BEGIN PRIVATE KEY-----' }],
    ['action trop longue', { action: `a.${'b'.repeat(63)}` }],
  ])('refuse un événement mal formé : %s', (_label, change) => {
    expect(codeOf(() => validateAuditEvent({ ...event, ...change }))).toBe('AUDIT_EVENT_INVALID');
  });

  it('accepte une cible aux caractères non ASCII valides', () => {
    expect(() => validateAuditEvent({ ...event, target: 'd\u00e9p\u00f4t \u{1F600}' })).not.toThrow();
  });

  it('rend les détails canoniques et refuse ceux qui portent un secret', () => {
    expect(validateAuditEvent({ ...event, ip: '2001:db8::1', details: { b: 1, a: 2 } })).toBe('{"a":2,"b":1}');
    expect(codeOf(() => validateAuditEvent({ ...event, details: { token: 'x' } }))).toBe('AUDIT_DETAILS_INVALID');
  });
});

describe('checkpointPayload', () => {
  const checkpoint = { seq: 42, hash: H1, at: 1_800_000_000_000 };

  it('produit le JSON canonique de {seq, hash, at}', () => {
    expect(checkpointPayload(checkpoint)).toBe(`{"at":1800000000000,"hash":"${H1}","seq":42}`);
  });

  it('égale octet pour octet le contenu que le signataire signe', async () => {
    const auditKey: KeyRecord = {
      id: '01JKEY000000000000000AUDIT',
      kind: 'openpgp',
      purpose: 'audit',
      fingerprint: 'b'.repeat(40),
      publicKey: 'publique',
      identity: null,
      state: 'active',
      createdAt: 0,
      expiresAt: null,
    };
    const request = parseRequest({ op: 'sign', keyId: auditKey.id, kind: 'audit-checkpoint', checkpoint });
    if (request.op !== 'sign') throw new Error('demande inattendue');
    const prepared = await prepareSignature(
      request,
      auditKey,
      new Date(checkpoint.at),
      { maxClockSkewMs: 0, maxValidUntilDays: 7 },
      { lastSignedCheckpoint: () => null },
    );
    expect(Buffer.from(prepared.content).toString('utf8')).toBe(checkpointPayload(checkpoint));
  });

  it.each([
    ['seq nul', { seq: 0 }],
    ['seq non entier', { seq: 1.5 }],
    ['hachage en majuscules', { hash: H1.toUpperCase() }],
    ['hachage court', { hash: 'ab' }],
    ['horodatage négatif', { at: -1 }],
  ])('refuse un point de contrôle que le signataire refuserait : %s', (_label, change) => {
    expect(codeOf(() => checkpointPayload({ ...checkpoint, ...change }))).toBe('AUDIT_CHECKPOINT_INVALID');
  });
});

describe('checkpointDue', () => {
  const policy = { everyEvents: 1000, everyMs: 3_600_000 };
  const head = (seq: number) => ({ seq, hash: H1 });

  it("rien à signer quand l'audit est vide ou déjà couvert", () => {
    expect(checkpointDue(null, null, 0, policy)).toBe(false);
    expect(checkpointDue(head(5), { seq: 5, at: 0 }, 10 * 3_600_000, policy)).toBe(false);
  });

  it('premier point de contrôle dès la première entrée', () => {
    expect(checkpointDue(head(1), null, 0, policy)).toBe(true);
  });

  it('dû après N entrées ou après la durée, au premier des deux', () => {
    const last = { seq: 10, at: 1_000_000 };
    expect(checkpointDue(head(1009), last, 1_000_001, policy)).toBe(false);
    expect(checkpointDue(head(1010), last, 1_000_001, policy)).toBe(true);
    expect(checkpointDue(head(11), last, 1_000_000 + 3_599_999, policy)).toBe(false);
    expect(checkpointDue(head(11), last, 1_000_000 + 3_600_000, policy)).toBe(true);
  });

  it('refuse une politique non strictement positive', () => {
    expect(codeOf(() => checkpointDue(head(1), null, 0, { everyEvents: 0, everyMs: 1 }))).toBe(
      'AUDIT_CHECKPOINT_POLICY',
    );
    expect(codeOf(() => checkpointDue(head(1), null, 0, { everyEvents: 1, everyMs: Number.NaN }))).toBe(
      'AUDIT_CHECKPOINT_POLICY',
    );
  });
});
