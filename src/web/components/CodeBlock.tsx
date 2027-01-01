import { COPY_SCOPE, CopyAction } from './CopyAction.js';
import { VisibleText } from './VisibleText.js';

interface CodeBlockProps {
  /** Ce que contient le bloc (« Configuration apt »), affiché et lu. */
  readonly label: string;
  readonly code: string;
}

/** La copie reprend le texte affiché, codes des caractères cachés compris. */
export function CodeBlock({ label, code }: CodeBlockProps) {
  return (
    <figure class="code-block" {...COPY_SCOPE}>
      <figcaption class="code-block-header">
        {label}
        <CopyAction />
      </figcaption>
      {/* Une ligne longue défile dans cette région, que le clavier doit pouvoir atteindre. */}
      <section class="code-block-body" aria-label={label} tabindex={0}>
        <pre x-ref="copySource">
          <code>
            <VisibleText text={code} />
          </code>
        </pre>
      </section>
    </figure>
  );
}
