// Types des empreintes de payload inscrites dans l'en-tête d'un RPM (payload-digests.ts).

/** `Alt` : empreinte du payload décompressé, telle que rpmbuild l'écrit. */
export type PayloadDigestName = 'sha256' | 'sha256Alt' | 'sha512' | 'sha512Alt' | 'sha3_256' | 'sha3_256Alt';

/** Empreintes présentes, en hexadécimal minuscule. */
export type PayloadDigests = Readonly<Partial<Record<PayloadDigestName, string>>>;
