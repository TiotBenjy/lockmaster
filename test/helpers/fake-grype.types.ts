// Types du faux binaire Grype (implémentation : fake-grype.ts, test/fixtures/scan/fake-grype.mjs).

/** Sorties réelles réduites (test/fixtures/scan/README.md). */
export type GrypeOutputName =
  'deb' | 'rpm' | 'apk' | 'empty' | 'no-distro' | 'eol-rpm' | 'eol-empty' | 'ignored' | 'db-status';

/** Réponse d'une commande ; sans champ, elle sort à 0 sans rien écrire. */
export interface FakeGrypeReply {
  readonly stdout?: string;
  readonly stderr?: string;
  readonly exitCode?: number;
  /** Ne répond jamais et ignore SIGTERM. */
  readonly hang?: true;
  /** Écrit ce nombre d'octets sur la sortie standard. */
  readonly floodBytes?: number;
  /** Complète `stdout` par des espaces (JSON toujours valide) jusqu'à ce nombre d'octets. */
  readonly padToBytes?: number;
}

/** Réponse de `db update` : en cas de succès, état de la base installée, rendu ensuite par `db status`. */
export interface FakeGrypeUpdateReply extends FakeGrypeReply {
  readonly installs?: string;
  /** Écrit d'abord un fichier de ce nombre d'octets dans TMPDIR, comme l'archive téléchargée. */
  readonly writesTemp?: number;
}

export interface FakeGrypeScenario {
  readonly scan?: FakeGrypeReply;
  readonly status?: FakeGrypeReply;
  readonly search?: FakeGrypeReply;
  /** Sans `status`, `db status` rend l'état écrit par `db update` dans le dossier de la base. */
  readonly update?: FakeGrypeUpdateReply;
}

export interface FakeGrypeCall {
  readonly args: readonly string[];
  readonly env: Readonly<Record<string, string>>;
  readonly cwd: string;
  readonly cwdEntries: readonly string[];
  readonly sbom: unknown;
  readonly sbomMode: number | null;
}

export interface FakeGrype {
  /** Chemin absolu du lanceur, à donner comme `scanners.grype.binary`. */
  readonly binary: string;
  calls(): readonly FakeGrypeCall[];
}
