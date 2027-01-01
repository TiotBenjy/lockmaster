import { COPY_SCOPE, CopyAction } from './CopyAction.js';

interface CodeBlockProps {
  /** Ce que contient le bloc (« Configuration apt »), affiché et lu. */
  readonly label: string;
  readonly code: string;
}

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
          <code>{code}</code>
        </pre>
      </section>
    </figure>
  );
}
