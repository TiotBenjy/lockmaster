// Types des échantillons du canari ClamAV (SEC-14). Le code est dans samples.ts et les fichiers
// <format>-sample.ts.

export interface CanarySample {
  /** Paquet complet, construit en mémoire : jamais écrit sur disque, enregistré ni publié. */
  readonly bytes: Uint8Array;
  /** Nom du flux interne (InnerStream.name) qui cache le fichier de test et doit revenir FOUND. */
  readonly trappedStream: string;
}

export type CanarySampleBuilder = () => CanarySample;

export interface CpioFile {
  readonly name: string;
  readonly data: Uint8Array;
}
