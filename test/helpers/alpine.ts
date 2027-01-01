import Alpine from '@alpinejs/csp';
import { COMPONENTS } from '#web/client/registry.js';

// Monte un extrait de page avec la vraie build CSP d'Alpine et les vrais composants : un nom mal écrit dans un
// attribut, ou refusé par son évaluateur, échoue ici comme dans le navigateur. Environnement : happy-dom.

let isStarted = false;

function startOnce(): void {
  if (isStarted) return;
  for (const [name, factory] of Object.entries(COMPONENTS)) Alpine.data(name, factory);
  Alpine.start();
  isStarted = true;
}

/** Gardé avant qu'un test ne pose de fausses horloges. */
const realSetTimeout = globalThis.setTimeout;

/** Laisse Alpine traiter les ajouts du DOM (MutationObserver) et rafraîchir les attributs liés. */
export async function settle(): Promise<void> {
  await new Promise((resolve) => realSetTimeout(resolve, 0));
  await new Promise((resolve) => realSetTimeout(resolve, 0));
}

/** Remplace le corps du document par `html` et attend son initialisation. */
export async function mount(html: string): Promise<HTMLElement> {
  startOnce();
  document.body.innerHTML = html;
  await settle();
  return document.body;
}

export function find<T extends Element = HTMLElement>(selector: string): T {
  const element = document.querySelector<T>(selector);
  if (element === null) throw new Error(`élément absent : ${selector}`);
  return element;
}

/** Saisie dans un champ, comme le ferait un utilisateur. */
export async function type(selector: string, value: string): Promise<void> {
  const input = find<HTMLInputElement>(selector);
  input.value = value;
  input.dispatchEvent(new Event('input', { bubbles: true }));
  await settle();
}

export async function click(selector: string): Promise<void> {
  find(selector).click();
  await settle();
}

export async function press(selector: string, key: string): Promise<void> {
  find(selector).dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true }));
  await settle();
}
