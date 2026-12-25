// Version of this build. The image build passes the release version as
// VITE_APP_VERSION (frontend/Dockerfile, APP_VERSION build argument); a
// local build without it is "dev".

export const APP_VERSION: string = import.meta.env.VITE_APP_VERSION || 'dev';

/** True for a release version such as 0.3.0 or 0.3.0-rc.1. */
export function isReleaseVersion(version: string): boolean {
  return /^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version);
}

/**
 * Git ref of the source this build came from: the release tag (v0.3.0) for
 * a release build, main for a dev build.
 */
export function sourceRef(version: string = APP_VERSION): string {
  return isReleaseVersion(version) ? `v${version}` : 'main';
}
