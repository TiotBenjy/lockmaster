import { signatureIssuer, signingFingerprints } from '#crypto/openpgp.js';
import { rpmPublicationSource, rpmResignature } from '#db/repos/rpm-publication.js';
import type { RpmResignature } from '#db/repos/rpm-publication.types.js';
import { FormatError } from '#formats/common/errors.js';
import { DEFAULT_LIMITS } from '#formats/common/limits.js';
import { locateMainHeader, readHeaderSignature } from '#formats/rpm/layout.js';
import type { BlobStore } from '#storage/types.js';
import type { PublishDeps } from '../types.js';
import type { RpmHeaderRange, RpmPublisherOptions } from './types.js';

// Ce que le publieur RPM lit en base et dans les blobs.

type SourceDeps = Pick<PublishDeps, 'db' | 'blobs'>;

export function rpmPublisherSources({
  db,
  blobs,
}: SourceDeps): Pick<RpmPublisherOptions, 'packageSource' | 'resignedHeader'> {
  // Une clé publique se lit en quelques millisecondes : une fois par clé, pas une fois par paquet.
  const fingerprintsByKey = new Map<string, readonly string[]>();

  async function signingKeysOf({ keys }: RpmResignature): Promise<Set<string>> {
    const accepted = new Set<string>();
    for (const { fingerprint, publicKey } of keys) {
      let fingerprints = fingerprintsByKey.get(fingerprint);
      if (fingerprints === undefined) {
        fingerprints = await signingFingerprints(publicKey);
        fingerprintsByKey.set(fingerprint, fingerprints);
      }
      for (const accepting of fingerprints) accepted.add(accepting);
    }
    return accepted;
  }

  /**
   * Seul endroit qui répond à « ce paquet est-il re-signé par ce dépôt ? ». `derived_from` dit que le paquet vient d'une re-signature, mais un
   * artefact est commun à tous les dépôts : re-signé par l'un puis déposé dans un autre, il l'aurait aussi.
   * L'émetteur annoncé par la signature dit lequel. Il n'est pas prouvé ici (la signature l'a été à la
   * re-signature) : il ne suffit donc pas sans `derived_from`, qu'un paquet reçu n'a pas.
   */
  async function resignedHeader(packageId: string): Promise<RpmHeaderRange | undefined> {
    const resignature = rpmResignature(db, packageId);
    if (resignature === undefined || resignature.derivedFrom === null) return undefined;
    const signed = await readSignedHeader(blobs, resignature);
    if (signed === undefined) return undefined;
    return (await signingKeysOf(resignature)).has(signed.issuer) ? signed.range : undefined;
  }

  return { packageSource: (packageId) => rpmPublicationSource(db, packageId), resignedHeader };
}

interface SignedHeader {
  /** Empreinte de la clé qui annonce avoir signé l'en-tête. */
  readonly issuer: string;
  readonly range: RpmHeaderRange;
}

/**
 * Quelques Kio en tête du blob, sans revérifier son sha256 : l'envoi vers les cibles le fait. Un blob illisible n'a
 * pas d'émetteur, et le refus qui suit nomme le paquet.
 */
async function readSignedHeader(
  blobs: BlobStore,
  { artifact, size }: RpmResignature,
): Promise<SignedHeader | undefined> {
  const file = blobs.source(artifact, size);
  const options = { limits: DEFAULT_LIMITS };
  try {
    const signature = await readHeaderSignature(file, options);
    const issuer = signature === undefined ? undefined : await signatureIssuer(signature);
    if (issuer === undefined) return undefined;
    const { headerStart, length } = await locateMainHeader(file, options);
    return { issuer, range: { start: headerStart, end: headerStart + length } };
  } catch (error) {
    if (error instanceof FormatError) return undefined;
    throw error;
  }
}
