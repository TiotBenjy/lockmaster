// Types du conteneur clamd des tests e2e (implémentation : clamd-server.ts).

export interface ClamdServer {
  /** Socket Unix monté depuis le conteneur (`unix:///...`). */
  readonly unixAddress: string;
  /** Port TCP publié sur 127.0.0.1 (`tcp://127.0.0.1:<port>`). */
  readonly tcpAddress: string;
  logs(): Promise<string>;
  stop(): Promise<void>;
}
