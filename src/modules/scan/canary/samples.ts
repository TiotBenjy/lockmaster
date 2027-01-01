import type { PackageFormatName } from '#domain/package.js';
import { apkSample } from './apk-sample.js';
import { debSample } from './deb-sample.js';
import { rpmSample } from './rpm-sample.js';
import type { CanarySampleBuilder } from './types.js';

// Échantillons du canari ClamAV par format (SEC-14, docs/04 §2.3) : un paquet piégé construit en mémoire à
// chaque passage. Ajouter un format, c'est ajouter son échantillon ici (le typage l'exige).

export const CANARY_SAMPLES: Readonly<Record<PackageFormatName, CanarySampleBuilder>> = {
  deb: debSample,
  rpm: rpmSample,
  apk: apkSample,
};
