// Resolves the `@netmapper/pro` alias for vite.config.ts and vitest.config.ts.
// An edition build places its UI module at src/pro/; Core falls back to the
// empty stub. NETMAPPER_PRO_UI can point at a module elsewhere on disk.
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const here = (p: string) => fileURLToPath(new URL(p, import.meta.url));

export function proAliasTarget(): string {
  const override = process.env.NETMAPPER_PRO_UI;
  if (override) return override;
  const edition = here('./src/pro/index.tsx');
  return existsSync(edition) ? edition : here('./src/extensions/pro-stub.ts');
}
