import type { PackageFormatName } from '#domain/package.js';
import { apkRules } from './apk.js';
import { debRules } from './deb.js';
import { rpmRules } from './rpm.js';
import type { FormatRules } from './types.js';

/** Seul endroit du pipeline où un format est relié à ses règles. */
export const FORMAT_RULES: Readonly<Record<PackageFormatName, FormatRules>> = {
  deb: debRules,
  rpm: rpmRules,
  apk: apkRules,
};
