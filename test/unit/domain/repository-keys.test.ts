import { describe, expect, it } from 'vitest';
import { isRepositoryName } from '#domain/repository.js';
import { apkKeyFile, aptKeyringFiles, rpmKeyFile } from '#domain/repository-keys.js';
import { parseApk } from '#formats/apk/format.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { BufferSource } from '#formats/common/source.js';
import { writeCanonicalTar } from '#formats/common/tar-canonical.js';
import { buildApk, signatureEntry } from '#test/fixtures/builders/apk.js';

// Noms des clés publiées (docs/03 §5) : un nom par dépôt et par clé, accepté par les clients.

const FINGERPRINT = `1a2b3c4d${'0'.repeat(56)}`;
const LATE_EVENING_IN_PARIS = Date.parse('2027-03-04T23:30:00Z');
const LONGEST_REPO_NAME = `a${'b'.repeat(63)}`;

const apkKey = (patch: Partial<Parameters<typeof apkKeyFile>[0]> = {}) =>
  apkKeyFile({ repoName: 'alpine-3.20', createdAt: LATE_EVENING_IN_PARIS, fingerprint: FINGERPRINT, ...patch });

describe('noms des fichiers de clé', () => {
  it('apt : trousseau binaire et armure, un par dépôt', () => {
    expect(aptKeyringFiles('debian-bookworm')).toEqual({
      binary: 'lockmaster-debian-bookworm-archive-keyring.gpg',
      armored: 'lockmaster-debian-bookworm-archive-keyring.asc',
    });
  });

  it('rpm : un fichier par dépôt', () => {
    expect(rpmKeyFile('rocky-9')).toBe('RPM-GPG-KEY-lockmaster-rocky-9');
  });

  it('apk : dépôt, date UTC de création et début de l empreinte', () => {
    expect(apkKey()).toBe('lockmaster-alpine-3.20-20270304-1a2b3c4d.rsa.pub');
  });

  it('apk : deux clés créées le même jour ont deux noms', () => {
    expect(apkKey({ fingerprint: `ffffffff${'0'.repeat(56)}` })).not.toBe(apkKey());
  });

  it('apk : le nom le plus long tient dans une entrée de signature du tar canonique', () => {
    expect(isRepositoryName(LONGEST_REPO_NAME)).toBe(true);
    const path = `.SIGN.RSA256.${apkKey({ repoName: LONGEST_REPO_NAME })}`;
    const write = () => writeCanonicalTar([{ path, mode: 0o644, data: new Uint8Array(1) }], { endMarker: false });
    expect(write).not.toThrow();
  });

  it.each(['alpine-3.20', LONGEST_REPO_NAME, '9'])('apk : nom de clé lu par notre parseur (%s)', async (repoName) => {
    const keyName = apkKey({ repoName });
    const apk = buildApk({ signature: [signatureEntry('RSA256', keyName)] });
    const parsed = await parseApk(new BufferSource(apk), { limits: DEFAULT_LIMITS });
    expect(parsed.signatures).toEqual([{ algorithm: 'RSA256', keyName }]);
  });

  it('apk : deux dépôts aux noms longs de même début ont deux noms de clé', () => {
    const prefix = 'a'.repeat(60);
    const first = apkKey({ repoName: `${prefix}-un` });
    const second = apkKey({ repoName: `${prefix}-deux`, fingerprint: `5e6f7a8b${'0'.repeat(56)}` });
    expect(first).not.toBe(second);
  });

  it('apk : refuse une empreinte ou une date invalides', () => {
    const invalid = expect.objectContaining({ code: 'KEY_INVALID' });
    expect(() => apkKey({ fingerprint: '../../etc' })).toThrow(invalid);
    expect(() => apkKey({ createdAt: Number.NaN })).toThrow(invalid);
  });
});
