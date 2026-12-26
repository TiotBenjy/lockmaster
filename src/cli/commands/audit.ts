import { Writable } from 'node:stream';
import { OpenPgpCheckpointVerifier } from '../../audit/checkpoint-verifier.js';
import { exportAuditJsonl } from '../../audit/export.js';
import type { AuditHead, AuditVerification } from '../../audit/types.js';
import { verifyAudit } from '../../audit/verify.js';
import { type Db, databasePath, openDatabase } from '../../db/connection.js';
import { LockmasterError } from '../../domain/errors.js';
import { type CommandContext, loadContextConfig, type Output } from '../context.js';

// `lockmaster audit verify` et `lockmaster audit export` (SEC-21, docs/05 §Export et vérification).
// verify : code 0 si la chaîne est valide, 1 sinon. Sans ancre exportée hors hôte (--anchor seq:hachage)
// ni empreintes de clés d'audit obtenues hors de la base (--trusted-fingerprint, séparées par des
// virgules), seule la cohérence interne est vérifiée : un avertissement explicite le dit. Ancre et
// empreintes vont ensemble (docs/05).
// export : une ligne JSON par entrée puis par point de contrôle, sur la sortie standard.

const ANCHOR = /^([1-9][0-9]{0,15}):([0-9a-fA-F]{64})$/;

function parseAnchor(value: string | boolean | undefined): AuditHead | undefined {
  if (value === undefined) return undefined;
  const match = typeof value === 'string' ? ANCHOR.exec(value) : null;
  if (match === null || match[1] === undefined || match[2] === undefined) {
    throw new LockmasterError('AUDIT_VERIFY_OPTIONS', '--anchor attend <numéro>:<hachage SHA-256 en hexadécimal>');
  }
  return { seq: Number(match[1]), hash: match[2].toLowerCase() };
}

function parseFingerprints(value: string | boolean | undefined): string[] | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== 'string' || value.trim() === '') {
    throw new LockmasterError('AUDIT_VERIFY_OPTIONS', '--trusted-fingerprint attend une ou plusieurs empreintes');
  }
  return value.split(',').map((fingerprint) => fingerprint.trim());
}

function openForAudit(ctx: CommandContext): Db {
  const config = loadContextConfig(ctx);
  return openDatabase(databasePath(config.server.data_dir), { create: false });
}

function report(result: AuditVerification, out: Output): number {
  if (!result.ok) {
    out.write(`chaîne d'audit INVALIDE : ${result.code} au numéro ${result.at}\n`);
    return 1;
  }
  const head = result.head === null ? 'aucune entrée' : `tête ${result.head.seq}:${result.head.hash}`;
  const lines = [`chaîne d'audit valide : ${result.count} entrées, ${result.checkpoints} points de contrôle, ${head}`];
  if (result.anchored) lines.push('ancre retrouvée');
  if (result.keysPinned && result.checkpoints > 0) {
    lines.push("clés épinglées : chaque point de contrôle est signé par une clé d'audit attendue");
  }
  lines.push(`${result.uncovered} entrées après le dernier point de contrôle, non couvertes par une signature`);
  if (!result.anchored) {
    lines.push(
      'AVERTISSEMENT : sans ancre exportée hors hôte (--anchor seq:hachage), une troncature de la queue ou la ' +
        'suppression de tous les points de contrôle passe inaperçue',
    );
  }
  if (result.keysPinned && result.checkpoints === 0) {
    lines.push(
      "AVERTISSEMENT : aucun point de contrôle, les empreintes n'ont rien vérifié (le premier est signé par " +
        'lockmaster serve)',
    );
  }
  if (!result.keysPinned) {
    lines.push(
      'AVERTISSEMENT : sans empreinte obtenue hors de la base (--trusted-fingerprint), qui réécrit le fichier ' +
        'peut substituer sa clé et re-signer les points de contrôle',
    );
  }
  out.write(`${lines.join('\n')}\n`);
  return 0;
}

export async function auditVerifyCommand(ctx: CommandContext): Promise<number> {
  const anchor = parseAnchor(ctx.options['anchor']);
  const trustedFingerprints = parseFingerprints(ctx.options['trusted-fingerprint']);
  const db = openForAudit(ctx);
  try {
    const result = await verifyAudit(db, {
      verifier: new OpenPgpCheckpointVerifier(),
      ...(anchor === undefined ? {} : { anchor }),
      ...(trustedFingerprints === undefined ? {} : { trustedFingerprints }),
    });
    return report(result, ctx.runtime.stdout);
  } finally {
    db.close();
  }
}

/** Flux d'écriture vers la sortie de la CLI. */
function outputStream(out: Output): Writable {
  return new Writable({
    write(chunk: Buffer, _encoding, callback) {
      out.write(chunk.toString('utf8'));
      callback();
    },
  });
}

export async function auditExportCommand(ctx: CommandContext): Promise<number> {
  const db = openForAudit(ctx);
  try {
    await exportAuditJsonl(db, outputStream(ctx.runtime.stdout));
    return 0;
  } finally {
    db.close();
  }
}
