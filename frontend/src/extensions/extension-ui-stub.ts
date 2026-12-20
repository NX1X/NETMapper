// Default target of the `@netmapper/extension-ui` alias: NETMapper Core has no
// edition extensions. See ./types.ts for how an edition build replaces this module.
import type { EditionManifest } from './types';

const manifest: EditionManifest = {
  edition: 'core',
  features: [],
  pages: [],
  navItems: [],
  settingsTabs: [],
  headerWidgets: [],
  gates: [],
  commands: [],
  aboutRows: [],
  aboutDialogSections: [],
};

export default manifest;
