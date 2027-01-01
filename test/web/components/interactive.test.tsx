// @vitest-environment happy-dom
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { ComponentProps } from 'preact';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { internalPath } from '#domain/internal-path.js';
import { click, find, settle, type } from '#test/helpers/alpine.js';
import { REPO_ROOT } from '#test/helpers/run-script.js';
import { show } from '#test/helpers/web.js';
import { Button } from '#web/components/Button.js';
import { CodeBlock } from '#web/components/CodeBlock.js';
import { ConfirmDialog } from '#web/components/ConfirmDialog.js';
import { Field } from '#web/components/Field.js';
import type { FieldError } from '#web/components/Field.types.js';
import { Flash } from '#web/components/Flash.js';
import { Form } from '#web/components/Form.js';
import { SecretOnce } from '#web/components/SecretOnce.js';
import { ThemeToggle } from '#web/components/ThemeToggle.js';
import { renderFragment } from '#web/render.js';

// Câblage réel : le HTML des composants TSX, piloté par les vrais composants Alpine.

describe('Flash', () => {
  it("succès en statut qui s'efface, erreur en alerte persistante avec sa reprise", async () => {
    await show(
      <Flash
        messages={[
          { kind: 'success', text: 'Paquet approuvé.' },
          {
            kind: 'error',
            text: 'Cible injoignable.',
            action: { href: internalPath('/jobs/1'), label: 'Voir le job' },
          },
        ]}
      />,
    );
    const [success, error] = document.querySelectorAll<HTMLElement>('[data-flash]');
    expect(success?.getAttribute('role')).toBe('status');
    expect(success?.hasAttribute('data-autodismiss')).toBe(true);
    expect(error?.getAttribute('role')).toBe('alert');
    expect(error?.hasAttribute('data-autodismiss')).toBe(false);
    expect(error?.querySelector('a')?.textContent).toBe('Voir le job');
    await click('[role="alert"] button');
    expect(document.querySelector('[role="alert"]')).toBeNull();
    expect(document.querySelectorAll('[data-flash]')).toHaveLength(1);
  });

  it('garde une région annoncée même vide, pour les messages ajoutés par htmx', async () => {
    await show(<Flash messages={[]} />);
    expect(find('#flash').getAttribute('aria-live')).toBe('polite');
    expect(find('#flash').childNodes).toHaveLength(0);
  });
});

describe('CodeBlock et SecretOnce', () => {
  afterEach(() => vi.unstubAllGlobals());

  it("copie exactement le code affiché et l'annonce", async () => {
    const writeText = vi.fn(async () => undefined);
    vi.stubGlobal('navigator', { clipboard: { writeText } });
    await show(<CodeBlock label="Configuration apt" code={'deb <url>\n  main\n'} />);
    expect(find('.code-block-body').getAttribute('aria-label')).toBe('Configuration apt');
    await click('button');
    await settle();
    expect(writeText).toHaveBeenCalledExactlyOnceWith('deb <url>\n  main\n');
    expect(find('[role="status"]').textContent).toBe('Copié');
  });

  it.each([
    ['202a', '202b', '202c', '202d', '202e'],
    ['2066', '2067', '2068', '2069', '200e', '200f', '061c'],
    ['200b', '200c', '200d', '2060', 'feff', '00ad', '3164', 'e0041'],
    ['00a0', '2028', '2029', '0000', '001b', '000d', '009b'],
    ['1d159', '16fe4', '0334', '0335', '0336', '0337', '0338', '20d2', '20e0', '20e5'],
  ])('rend visibles les caractères qui trompent le relecteur (%s...)', async (...codes) => {
    for (const code of codes) {
      const hidden = String.fromCodePoint(Number.parseInt(code, 16));
      await show(<CodeBlock label="postinst" code={`rm${hidden} -rf`} />);
      const marker = `[U+${code.toUpperCase().padStart(4, '0')}]`;
      expect(find('pre').textContent).toBe(`rm${marker} -rf`);
      expect(find('pre .hidden-character').textContent).toBe(marker);
    }
  });

  it("impose l'ordre logique : des lettres hébraïques ou arabes ne déplacent pas les arguments", async () => {
    await show(<CodeBlock label="postinst" code={'ln \u05d0 755 644 \u05d1\u202e'} />);
    const sheet = document.createElement('style');
    sheet.textContent = readFileSync(join(REPO_ROOT, 'src/web/static/app.css'), 'utf8').replace(/^@import.*$/m, '');
    document.head.append(sheet);
    try {
      const style = getComputedStyle(find('pre .visible-text'));
      expect([style.direction, style.unicodeBidi]).toEqual(['ltr', 'bidi-override']);
      expect(find('.visible-text').textContent).toBe('ln \u05d0 755 644 \u05d1[U+202E]');
      expect(find('pre').textContent).toBe(find('.visible-text').textContent);
    } finally {
      sheet.remove();
    }
  });

  it('laisse intacts lignes, tabulations, accents et autres écritures', async () => {
    const code = 'if true; then\n\techo "\u00e9t\u00e9 \u65e5\u672c \u05d0"\nfi\n';
    await show(<CodeBlock label="postinst" code={code} />);
    expect(find('pre').textContent).toBe(code);
    expect(document.querySelector('.hidden-character')).toBeNull();
  });

  it("secret : lecture seule, avertissement, case exigée avant de quitter, secret jamais dans l'URL", async () => {
    await show(<SecretOnce label="Jeton d'API" value="lkm_exemple" doneHref={internalPath('/me')} />);
    const secret = find<HTMLInputElement>('input[readonly]');
    expect(secret.value).toBe('lkm_exemple');
    expect(secret.getAttribute('autocomplete')).toBe('off');
    expect(secret.hasAttribute('name')).toBe(false);
    expect(find(`label[for="${secret.id}"]`).textContent).toBe("Jeton d'API");
    expect(document.body.textContent).toContain('ne sera plus affiché');
    const form = find<HTMLFormElement>('form');
    expect(form.getAttribute('action')).toBe('/me');
    expect(form.contains(secret)).toBe(false);
    expect(form.checkValidity()).toBe(false);
    find<HTMLInputElement>('input[type="checkbox"]').checked = true;
    expect(form.checkValidity()).toBe(true);
  });
});

describe('liens reçus par les composants', () => {
  it('le type refuse une chaîne non validée', () => {
    // @ts-expect-error une URL passe par internalPath ou parseInternalPath.
    renderFragment(<SecretOnce label="Jeton" value="a" doneHref="javascript:alert(1)" />);
    // @ts-expect-error même règle pour une action de formulaire.
    renderFragment(<Form action="//autre.exemple" csrfToken="a" children="" />);
  });
});

describe('Field et Form', () => {
  const form = (errors: readonly FieldError[] = []) => (
    <Form action={internalPath('/comptes')} csrfToken="jeton" errors={errors}>
      <Field
        name="login"
        label="Identifiant"
        help="Lettres minuscules."
        required
        autocomplete="username"
        errors={errors}
      />
      <Field name="note" label="Note" errors={errors} />
      <Button type="submit" variant="primary">
        Créer le compte
      </Button>
    </Form>
  );

  it('libellé visible, aide reliée, champ obligatoire écrit, jeton CSRF', async () => {
    await show(form());
    const input = find<HTMLInputElement>('#login');
    expect(find('label[for="login"]').textContent).toBe('Identifiant (obligatoire)');
    expect(find('label[for="note"]').textContent).toBe('Note');
    expect(input.getAttribute('aria-describedby')).toBe('login-help');
    expect(input.getAttribute('autocomplete')).toBe('username');
    expect(input.required).toBe(true);
    expect(find('#login-error').hidden).toBe(true);
    expect(find('form').getAttribute('method')).toBe('post');
    expect(find<HTMLInputElement>('input[name="_csrf"]').value).toBe('jeton');
  });

  it('refus du serveur : erreur sous le champ, récapitulatif relié et focalisé', async () => {
    await show(form([{ field: 'login', message: 'Identifiant déjà pris.' }]));
    const input = find('#login');
    expect(input.getAttribute('aria-invalid')).toBe('true');
    expect(input.getAttribute('aria-describedby')).toBe('login-help login-error');
    expect(find('#login-error').textContent).toBe('Identifiant déjà pris.');
    expect(find('#note').hasAttribute('aria-invalid')).toBe(false);
    const link = find('[data-error-summary] a');
    expect([link.getAttribute('href'), link.textContent]).toEqual(['#login', 'Identifiant déjà pris.']);
    expect(document.activeElement).toBe(find('[data-error-summary]'));
  });

  it('envoi incomplet retenu dans le navigateur, avec le message du serveur', async () => {
    await show(form());
    const sent = vi.fn((event: Event) => event.preventDefault());
    find('form').addEventListener('submit', sent);
    find('form').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    await settle();
    expect(sent).not.toHaveBeenCalled();
    expect(find('#login-error').textContent).toBe('Renseignez ce champ.');
    expect(document.activeElement).toBe(find('[data-error-summary]'));
  });

  it("un mot de passe n'est jamais renvoyé dans la page", async () => {
    await show(<Field name="password" label="Mot de passe" type="password" value="secret" />);
    expect(find('#password').hasAttribute('value')).toBe(false);
  });
});

describe('ConfirmDialog', () => {
  const simple: ComponentProps<typeof ConfirmDialog> = {
    title: 'Supprimer le dépôt',
    message: 'Les paquets publiés ne seront plus servis.',
    target: [{ label: 'Dépôt', value: 'debian-interne' }],
    action: internalPath('/admin/repos/debian-interne/delete'),
    csrfToken: 'jeton',
    confirmLabel: 'Supprimer debian-interne',
    cancelHref: internalPath('/admin/repos'),
    presentation: 'dialog',
  };
  const named = { ...simple, expectedName: 'debian-interne' };

  it('dialogue : nommé, rappelle la cible, exige le nom', async () => {
    await show(<ConfirmDialog {...named} />);
    const dialog = find<HTMLDialogElement>('dialog');
    expect(dialog.open).toBe(true);
    expect(find(`#${dialog.getAttribute('aria-labelledby')}`).textContent).toBe('Supprimer le dépôt');
    expect(find('dd').textContent).toBe('debian-interne');
    const submit = find<HTMLButtonElement>('button[type="submit"]');
    expect(submit.textContent).toBe('Supprimer debian-interne');
    expect(submit.disabled).toBe(true);
    await type('input[data-confirm-name]', 'debian-interne');
    expect(submit.disabled).toBe(false);
    expect(find<HTMLInputElement>('input[name="_csrf"]').value).toBe('jeton');
  });

  it('page sans JavaScript : même contenu, aucun dialogue, bouton utilisable', async () => {
    const page = <ConfirmDialog {...named} presentation="page" />;
    expect(renderFragment(page)).not.toMatch(/\sdisabled/);
    await show(page);
    expect(document.querySelector('dialog')).toBeNull();
    expect(find('section a').getAttribute('href')).toBe('/admin/repos');
  });

  it('sans nom exigé : aucun champ de saisie', async () => {
    await show(<ConfirmDialog {...simple} />);
    expect(document.querySelectorAll('input:not([type="hidden"])')).toHaveLength(0);
    expect(find<HTMLButtonElement>('button[type="submit"]').disabled).toBe(false);
  });
});

describe('ThemeToggle', () => {
  it('coche le thème en cours et applique un nouveau choix', async () => {
    await show(<ThemeToggle theme="dark" />);
    const inputs = [...document.querySelectorAll<HTMLInputElement>('input')];
    expect(inputs.filter((input) => input.checked).map((input) => input.value)).toEqual(['dark']);
    expect(find('legend').textContent).toBe('Thème');
    expect(inputs.map((input) => input.getAttribute('aria-label'))).toEqual(['Clair', 'Sombre', 'Système']);
    const light = find<HTMLInputElement>('input[value="light"]');
    light.checked = true;
    light.dispatchEvent(new Event('change', { bubbles: true }));
    expect(document.documentElement.dataset['theme']).toBe('light');
  });
});
