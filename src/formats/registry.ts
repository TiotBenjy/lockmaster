// Formats pris en charge, par nom (principe ouvert/fermé) : les appelants choisissent un format par le
// nom du dépôt, sans `switch` répété.

import type { PackageFormatName } from '#domain/package.js';
import { apkFormat } from './apk/format.js';
import { debFormat } from './deb/format.js';
import type { PackageFormat } from './package-format.js';
import { rpmFormat } from './rpm/format.js';

export const PACKAGE_FORMATS: Readonly<Record<PackageFormatName, PackageFormat>> = {
  deb: debFormat,
  rpm: rpmFormat,
  apk: apkFormat,
};
