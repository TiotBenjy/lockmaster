import type { LinkAction } from './Button.types.js';

interface EmptyStateProps {
  /** Ce qui manque et pourquoi, en une phrase. */
  readonly message: string;
  readonly action?: LinkAction;
}

export function EmptyState({ message, action }: EmptyStateProps) {
  return (
    <div class="empty-state">
      <p>{message}</p>
      {action !== undefined && (
        <a class="button button-secondary" href={action.href}>
          {action.label}
        </a>
      )}
    </div>
  );
}
