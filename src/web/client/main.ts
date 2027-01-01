import Alpine from '@alpinejs/csp';
import { COMPONENTS } from './registry.js';

// Point d'entrée du navigateur, compilé par esbuild en static/app.js (scripts/build-client.mjs). Build CSP
// d'Alpine : aucune évaluation de code, la CSP reste sans `unsafe-eval` (ADR-0011).

for (const [name, factory] of Object.entries(COMPONENTS)) Alpine.data(name, factory);
Alpine.start();
