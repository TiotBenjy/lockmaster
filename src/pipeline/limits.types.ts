// Types des limites de la réception (docs/02 §3.7, SEC-22, R4). Le code est dans limits.ts.

/** Exécution bornée : au plus N tâches à la fois, les suivantes attendent leur tour. */
export interface TaskSlots {
  run<T>(task: () => Promise<T>): Promise<T>;
}
