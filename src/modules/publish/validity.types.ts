/** Période pendant laquelle les clients acceptent une génération (`Date` à `Valid-Until` pour APT), en ms UTC. */
export interface ValidityWindow {
  createdAt: number;
  expiresAt: number;
}
