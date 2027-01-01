import type { AlpineComponentName } from '../contracts/alpine.types.js';
import { confirmDialog } from './components/confirm-dialog.js';
import { copyButton } from './components/copy-button.js';
import { flashQueue } from './components/flash-queue.js';
import { formValidation } from './components/form-validation.js';
import { navDisclosure } from './components/nav-disclosure.js';
import { themeToggle } from './components/theme-toggle.js';

/** Fabrique de chaque composant utilisable dans `x-data`. */
export const COMPONENTS: Readonly<Record<AlpineComponentName, () => object>> = {
  confirmDialog,
  copyButton,
  flashQueue,
  formValidation,
  navDisclosure,
  themeToggle,
};
