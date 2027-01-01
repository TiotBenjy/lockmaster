// Exécute un app.js compilé dans happy-dom, monte navDisclosure et clique. À lancer par Node avec
// `--disallow-code-generation-from-strings` : V8 refuse alors toute évaluation de chaîne, comme la CSP sans
// `unsafe-eval` dans un navigateur, quelle que soit la façon dont elle est écrite.
// Usage : node [drapeau] run-app-js.mjs <app.js> ; écrit l'état du bouton avant et après le clic.
import { createRequire } from 'node:module';
import { Window } from 'happy-dom';

const window = new Window({ url: 'https://lockmaster.test/' });
// app.js est un script de navigateur : il lit le DOM dans la portée globale.
for (const name of Object.getOwnPropertyNames(window)) {
  if (!(name in globalThis)) globalThis[name] = window[name];
}
for (const name of ['Event', 'CustomEvent', 'EventTarget']) globalThis[name] = window[name];
globalThis.window = window;
globalThis.document = window.document;

const settle = () => new Promise((resolve) => setTimeout(resolve, 20));

const root = document.createElement('div');
root.setAttribute('x-data', 'navDisclosure');
const button = document.createElement('button');
button.setAttribute('x-on:click', 'toggleNav');
button.setAttribute('x-bind:aria-expanded', 'navOpen');
button.setAttribute('x-ref', 'navToggle');
root.append(button);
document.body.append(root);

createRequire(import.meta.url)(process.argv[2]);
await settle();
const before = button.getAttribute('aria-expanded');
button.click();
await settle();
process.stdout.write(JSON.stringify({ before, after: button.getAttribute('aria-expanded') }));
await window.happyDOM.close();
