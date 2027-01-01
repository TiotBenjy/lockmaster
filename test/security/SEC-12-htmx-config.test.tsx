// @vitest-environment happy-dom
// @vitest-environment-options { "settings": { "handleDisabledFileLoadingAsSuccess": true } }
import type Htmx from 'htmx.org';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { renderPage } from '#test/helpers/web.js';

// SEC-12 : réglages de htmx posés par Layout, puis effet constaté avec le vrai htmx (même code que le fichier
// vendorisé, comparé au paquet par test/web/vendor-htmx.test.ts).

/** happy-dom n'a pas XPath, que htmx n'emploie que pour trouver les éléments à gestionnaire évalué. */
class HandlerQuery {
  createExpression() {
    return {
      evaluate(root: Element) {
        const found = [...root.querySelectorAll('*')].filter((element) =>
          element.getAttributeNames().some((name) => name.startsWith('hx-on')),
        );
        return { iterateNext: () => found.shift() ?? null };
      },
    };
  }
}

/** Le paquet décrit un module CommonJS, mais c'est son module ES, à export par défaut, qui est chargé. */
type HtmxApi = typeof Htmx.default;

let htmx: HtmxApi;
let metaContent = '';

beforeAll(async () => {
  const meta = renderPage().querySelector('meta[name="htmx-config"]');
  if (meta === null) throw new Error('meta htmx-config absente de Layout');
  metaContent = meta.getAttribute('content') ?? '';
  document.head.append(document.importNode(meta, true));
  vi.stubGlobal('XPathEvaluator', HandlerQuery);
  htmx = (await import('htmx.org')).default as unknown as HtmxApi;
  await new Promise((resolve) => setTimeout(resolve, 0));
});

afterAll(() => vi.unstubAllGlobals());

function clickInlineHandler(): string | undefined {
  document.body.replaceChildren();
  const button = document.createElement('button');
  button.setAttribute('hx-on:click', "document.body.dataset.ran = 'yes'");
  document.body.append(button);
  delete document.body.dataset['ran'];
  htmx.process(document.body);
  button.click();
  return document.body.dataset['ran'];
}

describe('SEC-12 : réglages de htmx', () => {
  it('la page interdit évaluation, balises script, autres origines et cache historique', () => {
    expect(JSON.parse(metaContent)).toMatchObject({
      allowEval: false,
      allowScriptTags: false,
      selfRequestsOnly: true,
      historyCacheSize: 0,
      includeIndicatorStyles: false,
    });
  });

  it('htmx les applique', () => {
    expect(htmx.config).toMatchObject(JSON.parse(metaContent) as object);
  });

  it("un gestionnaire évalué reste sans effet, et seul allowEval l'en empêche", () => {
    expect(clickInlineHandler()).toBeUndefined();
    htmx.config.allowEval = true;
    try {
      expect(clickInlineHandler()).toBe('yes');
    } finally {
      htmx.config.allowEval = false;
    }
  });

  it('une balise script reçue dans un fragment est retirée', () => {
    const target = document.createElement('div');
    document.body.append(target);
    htmx.swap(target, '<p>contenu</p><script>document.title = "x"</script>', {
      swapStyle: 'innerHTML',
      swapDelay: 0,
      settleDelay: 0,
    });
    expect(target.querySelector('p')?.textContent).toBe('contenu');
    expect(target.querySelector('script')).toBeNull();
  });
});
