import type { ContentInventory } from '#domain/content-inventory.js';
import type { PackageFacts, PolicyDocument, PolicyFinding, PolicyRule, PolicyWaiver } from '#domain/policy.types.js';
import { DEFAULT_POLICY } from '#domain/policy-default.js';

// Données de base des tests de politique : un paquet et une vulnérabilité qui ne déclenchent rien, dont
// chaque test ne change que le fait étudié.

export const NOW = Date.UTC(2026, 11, 31);
export const DAY_MS = 86_400_000;

export const PLAIN_CONTENT: ContentInventory = {
  entries: 3,
  setuid: [],
  setgid: [],
  devices: [],
  worldWritable: [],
  capabilities: [],
  extendedAttributes: [],
  sensitivePaths: [],
  sensitiveWritable: [],
  nonRootOwned: [],
  truncated: false,
};

const PLAIN_FACTS: PackageFacts = {
  repoId: 'repo-1',
  repoName: 'debian-bookworm',
  name: 'acme-agent',
  origin: 'upload',
  hasMaintainerScripts: false,
  isNewName: false,
  isProtectedName: false,
  nameAllowed: true,
  epochChanged: false,
  shadows: [],
  essential: false,
  content: PLAIN_CONTENT,
  exceedsUpstreamVersion: false,
  distroEndOfLife: false,
  uploadedBy: 'account-uploader',
  allowSelfApproval: false,
};

const PLAIN_FINDING: PolicyFinding = {
  vulnId: 'CVE-2026-0001',
  severity: 'low',
  cvss: 3.1,
  epss: 0.01,
  epssPercentile: 0.1,
  inKev: false,
  fixAvailable: false,
  publishedAt: NOW - 10 * DAY_MS,
};

const PLAIN_WAIVER: PolicyWaiver = {
  vulnId: 'CVE-2026-0001',
  packageName: null,
  repoId: null,
  createdBy: 'account-security',
  expiresAt: NOW + DAY_MS,
  revokedAt: null,
};

export const facts = (patch: Partial<PackageFacts> = {}): PackageFacts => ({ ...PLAIN_FACTS, ...patch });
export const finding = (patch: Partial<PolicyFinding> = {}): PolicyFinding => ({ ...PLAIN_FINDING, ...patch });
export const waiver = (patch: Partial<PolicyWaiver> = {}): PolicyWaiver => ({ ...PLAIN_WAIVER, ...patch });

/** Document réduit aux règles données. */
export const policyWith = (rules: PolicyRule[], patch: Partial<PolicyDocument> = {}): PolicyDocument => ({
  ...DEFAULT_POLICY,
  rules,
  ...patch,
});
