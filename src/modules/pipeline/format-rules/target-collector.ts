import { LockmasterError } from '#domain/errors.js';
import type { Relation } from '#domain/package.js';
import type { RelationTargets } from './types.js';

// Relevé des noms visés par un paquet, borné pendant la lecture : il s'exécute dans le fil principal, et une seule
// dépendance riche peut citer plus d'un million de noms.

/** Noms distincts visés, comparés ensuite un à un ; 102 au plus dans Rocky 9 et 10. */
const MAX_TARGETS = 10_000;

/** Noms lus, répétitions et capacités sans effet comprises ; 13 772 au plus dans Rocky 9 et 10 (noyau). */
const MAX_CITED_NAMES = 100_000;

const tooMany = () => new LockmasterError('PKG_TOO_MANY_RELATIONS', 'paquet qui vise trop de noms');

export function* relationNames(relations: readonly Relation[]): Generator<string> {
  for (const { name } of relations) yield name;
}

export class TargetCollector {
  readonly #distinct = new Set<string>();
  readonly #packages = new Set<string>();
  readonly #mustBeOwned = new Set<string>();
  readonly #patternBound = new Set<string>();
  readonly #unattributed = new Set<string>();
  readonly #conditions = new Set<string>();
  readonly #anchors = new Set<string>();
  #citedCount = 0;

  /** Rend les noms un à un ; lève PKG_TOO_MANY_RELATIONS dès que le paquet en a cité trop. */
  *read(names: Iterable<string>): Generator<string> {
    for (const name of names) {
      this.#citedCount += 1;
      if (this.#citedCount > MAX_CITED_NAMES) throw tooMany();
      yield name;
    }
  }

  /** Nom de paquet, comparé aux noms protégés ou possédés par un autre dépôt. */
  addPackage(name: string): void {
    this.#add(this.#packages, name);
  }

  /** Nom de paquet qui doit en plus appartenir au dépôt. */
  addOwnedPackage(name: string): void {
    this.addPackage(name);
    this.#add(this.#mustBeOwned, name);
  }

  /** Nom de paquet qui doit en plus suivre les motifs du dépôt. */
  addPatternBoundPackage(name: string): void {
    this.addPackage(name);
    this.#add(this.#patternBound, name);
  }

  /** Ce que rien ne rattache à un paquet. */
  addUnattributed(name: string): void {
    this.#add(this.#unattributed, name);
  }

  /** Condition d'installation automatique, requise avec toutes les autres. */
  addCondition(name: string, isAnchor: boolean): void {
    this.#add(this.#conditions, name);
    if (isAnchor) this.#add(this.#anchors, name);
  }

  targets(): RelationTargets {
    return {
      packages: [...this.#packages],
      mustBeOwned: [...this.#mustBeOwned],
      patternBound: [...this.#patternBound],
      unattributed: [...this.#unattributed],
      jointConditions: { cited: [...this.#conditions], anchors: [...this.#anchors] },
    };
  }

  #add(names: Set<string>, name: string): void {
    names.add(name);
    this.#distinct.add(name);
    if (this.#distinct.size > MAX_TARGETS) throw tooMany();
  }
}
