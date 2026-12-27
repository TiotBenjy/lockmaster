import { userInfo } from 'node:os';
import { LockmasterError } from '#domain/errors.js';
import type { CommandContext } from './context.js';

// Lecture des options des commandes (docs/06 §4). Une option mal formée est une erreur d'usage (code 64).

export function usage(message: string): LockmasterError {
  return new LockmasterError('CLI_USAGE', message);
}

/** Valeur texte d'une option, ou undefined si elle est absente. */
export function optionText(ctx: CommandContext, name: string): string | undefined {
  const value = ctx.options[name];
  if (value === undefined) return undefined;
  if (typeof value !== 'string' || value === '') throw usage(`--${name} attend une valeur`);
  return value;
}

export function requiredOptionText(ctx: CommandContext, name: string): string {
  const value = optionText(ctx, name);
  if (value === undefined) throw usage(`--${name} est obligatoire`);
  return value;
}

/** Liste séparée par des virgules ; `fallback` si l'option est absente. */
export function optionList(value: string | undefined, fallback: string[]): string[] {
  if (value === undefined) return fallback;
  return value.split(',').map((item) => item.trim());
}

/** Acteur de l'audit : `cli:<utilisateur système>` (docs/06 §4). */
export function cliActor(): string {
  const name = userInfo().username;
  if (/^[A-Za-z0-9._-]{1,64}$/.test(name)) return `cli:${name}`;
  return `cli:uid-${process.getuid?.() ?? 'inconnu'}`;
}
