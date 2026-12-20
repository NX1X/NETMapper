// Resolves the `@netmapper/extension-ui` alias for vite.config.ts and
// vitest.config.ts. An extension build places its UI module at
// src/extension-ui/; Core falls back to the empty stub.
// NETMAPPER_EXTENSION_UI can point at a module elsewhere on disk.
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const here = (p: string) => fileURLToPath(new URL(p, import.meta.url));

export function extensionUiAliasTarget(): string {
  const override = process.env.NETMAPPER_EXTENSION_UI;
  if (override) return override;
  const edition = here('./src/extension-ui/index.tsx');
  return existsSync(edition) ? edition : here('./src/extensions/extension-ui-stub.ts');
}
