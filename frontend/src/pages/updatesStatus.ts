// updatesStatus.ts - constants and the status rule of the Updates page
// (pages/Updates.tsx), in their own module so that file exports only
// components.

import { inAppDocHref, websiteGuideUrl } from '../data/page-help';
import type { ReleaseEnvKey, UpdateCheckResponse } from '../types';

/** release.env keys, in the order scripts/upgrade.sh takes them. */
export const RELEASE_ENV_KEYS: ReleaseEnvKey[] = [
  'NETMAPPER_VERSION',
  'NETMAPPER_BACKEND_DIGEST',
  'NETMAPPER_FRONTEND_DIGEST',
  'NETMAPPER_POSTGRES_DIGEST',
];

/** Release page of one version on GitHub: append the version. */
export const RELEASE_TAG_URL = 'https://github.com/NX1X/NETMapper/releases/tag/v';

/** The bundled upgrade guide, in the in-app guide viewer. */
export const UPGRADE_GUIDE_HREF = inAppDocHref({
  path: 'operations/upgrade.md',
  anchor: 'update-from-the-ui',
});

/** The upgrade guide on the website. */
export const UPGRADE_GUIDE_ONLINE = `${websiteGuideUrl('operations')}#upgrade`;

export type UpdateStatus = 'off' | 'available' | 'current' | 'failed' | 'pending';

/** Status of the check, with the reason when it failed. */
export function updateStatus(data: UpdateCheckResponse): {
  status: UpdateStatus;
  reason?: string;
} {
  if (data.enabled === false) return { status: 'off' };
  if (data.details) return { status: data.details.is_newer ? 'available' : 'current' };
  if (data.result) return { status: data.result.is_newer ? 'available' : 'current' };
  const reason = [data.details_error, data.error].filter(Boolean).join(' ');
  if (reason) return { status: 'failed', reason };
  return { status: 'pending' };
}
