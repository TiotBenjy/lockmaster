import type { PublishDeps } from './types.js';
import type { TargetEndpoint, VerifyDeps } from './verify.types.js';

// Types des jobs de publication. Le code est dans job.ts.

export interface PublishRequest {
  id: string;
  repo: string;
  channel: string;
  now: number;
  createdBy: string | null;
}

export type ChannelName = Pick<PublishRequest, 'repo' | 'channel'>;

export interface ResyncRequest extends PublishRequest {
  target: string;
}

export interface VerifyJobOptions {
  publish: PublishDeps;
  verify: VerifyDeps;
  endpoints: readonly TargetEndpoint[];
  newId: () => string;
}
