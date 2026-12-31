import { z } from 'zod';
import { LockmasterError } from '#domain/errors.js';
import { CVE_ID, decodeUtf8, feedInvalid } from './feed-format.js';
import type { KevCatalog, KevEntry } from './types.js';

// Catalogue KEV de la CISA (docs/04 §6), au schéma JSON publié avec le flux : seuls les champs utiles sont
// lus, les autres (et ceux qu'ajoutera une révision du schéma) sont tolérés. Le catalogue ne compte que
// quelques milliers d'entrées : la borne arrête un fichier aberrant avant l'insertion.

const MAX_ENTRIES = 100_000;
/** AAAA-MM-JJ, format `date` du schéma. */
const DAY = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;
/** Version du catalogue, gardée dans feed_state : ASCII imprimable court. */
const CATALOG_VERSION = /^[\x21-\x7e]{1,64}$/;

const entrySchema = z.object({
  cveID: z.string().regex(CVE_ID),
  dateAdded: z.string().regex(DAY),
  dueDate: z.string().regex(DAY),
  knownRansomwareCampaignUse: z.string().max(64).optional(),
});

const catalogSchema = z.object({
  catalogVersion: z.string().regex(CATALOG_VERSION),
  count: z.number().int().nonnegative(),
  vulnerabilities: z.array(entrySchema).min(1).max(MAX_ENTRIES),
});

function parseJson(bytes: Uint8Array): unknown {
  try {
    return JSON.parse(decodeUtf8(bytes));
  } catch (error) {
    if (error instanceof LockmasterError) throw error;
    throw feedInvalid('KEV : JSON illisible', error);
  }
}

/** Valide le catalogue ; une entrée par CVE (la dernière l'emporte). */
export function parseKev(bytes: Uint8Array): KevCatalog {
  const result = catalogSchema.safeParse(parseJson(bytes));
  if (!result.success) throw feedInvalid('KEV : catalogue non conforme', result.error);
  const { catalogVersion, count, vulnerabilities } = result.data;
  // `count` annonce le nombre d'entrées : un écart trahit un fichier tronqué ou recomposé.
  if (count !== vulnerabilities.length) throw feedInvalid('KEV : nombre d entrées différent de count');
  const entries = new Map<string, KevEntry>();
  for (const entry of vulnerabilities) {
    entries.set(entry.cveID, {
      cveId: entry.cveID,
      dateAdded: entry.dateAdded,
      dueDate: entry.dueDate,
      ransomware: entry.knownRansomwareCampaignUse === 'Known',
    });
  }
  return { catalogVersion, entries: [...entries.values()] };
}
