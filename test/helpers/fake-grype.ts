import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { FakeGrype, FakeGrypeCall, FakeGrypeScenario } from './fake-grype.types.js';
import { REPO_ROOT } from './run-script.js';

const FIXTURES = join(REPO_ROOT, 'test/fixtures/scan');

/** Sortie réelle réduite de Grype (origine : test/fixtures/scan/README.md). */
export function grypeOutput(name: 'deb' | 'rpm' | 'apk' | 'empty' | 'no-distro' | 'db-status'): string {
  return readFileSync(join(FIXTURES, `grype-${name}.json`), 'utf8');
}

/** Installe dans `parent` un lanceur exécutable qui joue le scénario. */
export function installFakeGrype(parent: string, scenario: FakeGrypeScenario): FakeGrype {
  const dir = mkdtempSync(join(parent, 'fake-grype-'));
  const record = join(dir, 'calls.jsonl');
  const scenarioPath = join(dir, 'scenario.json');
  const binary = join(dir, 'grype');
  writeFileSync(scenarioPath, JSON.stringify({ ...scenario, record }));
  const command = [process.execPath, join(FIXTURES, 'fake-grype.mjs'), scenarioPath].map((path) => `'${path}'`);
  writeFileSync(binary, `#!/bin/sh\nexec ${command.join(' ')} "$@"\n`, { mode: 0o755 });
  return {
    binary,
    calls() {
      if (!existsSync(record)) return [];
      const lines = readFileSync(record, 'utf8').trimEnd().split('\n');
      return lines.map((line) => JSON.parse(line) as FakeGrypeCall);
    },
  };
}
