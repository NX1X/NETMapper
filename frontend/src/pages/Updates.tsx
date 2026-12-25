// Updates - Settings > Updates (admin-only), route #/updates.
//
// Shows the running version, the latest Core release on GitHub, its release
// notes (rendered with the bundled-guide renderer, components/MarkdownDoc),
// a Breaking warning, skipped versions, and the upgrade steps with the four
// release.env values. NETMapper never runs the upgrade: the admin copies the
// values and runs scripts/upgrade.sh on the server.
//
// Data: GET /update-check (admins get `details`), "Check now" is
// POST /update-check/refresh (CSRF, short cooldown, audited).

import React, { useCallback, useEffect, useState } from 'react';
import {
  Alert,
  AlertTitle,
  Box,
  Button,
  Chip,
  CircularProgress,
  Divider,
  Link,
  Paper,
  Typography,
} from '@mui/material';
import {
  ContentCopy as CopyIcon,
  Launch as LaunchIcon,
  Refresh as RefreshIcon,
} from '@mui/icons-material';
import { updateCheckApi } from '../services/api';
import { ApiError } from '../services/client';
import { MarkdownDoc } from '../components/MarkdownDoc';
import { FeatureHint } from '../components/FeatureHint';
import type { ResolvedLink } from '../utils/docLinks';
import type { UpdateCheckResponse } from '../types';
import {
  RELEASE_ENV_KEYS,
  RELEASE_TAG_URL,
  UPGRADE_GUIDE_HREF,
  UPGRADE_GUIDE_ONLINE,
  updateStatus,
  type UpdateStatus,
} from './updatesStatus';

// Release notes come from GitHub: open only https links (in a new tab) and
// never load remote images (the alt text shows instead).
const resolveNotesLink = (href: string): ResolvedLink =>
  /^https:\/\//i.test(href.trim()) ? { kind: 'external', href: href.trim() } : { kind: 'none' };
const resolveNotesImage = (): string | null => null;

function formatDate(iso: string | null | undefined): string {
  if (!iso) return 'unknown';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? 'unknown' : d.toLocaleString();
}

const STATUS_CHIP: Record<UpdateStatus, { label: string; color: 'success' | 'warning' | 'default' | 'error' }> = {
  current: { label: 'Up to date', color: 'success' },
  available: { label: 'Update available', color: 'warning' },
  off: { label: 'Update check off', color: 'default' },
  failed: { label: 'Check failed', color: 'error' },
  pending: { label: 'Not checked yet', color: 'default' },
};

const CodeBlock: React.FC<{ text: string; label: string; testId: string }> = ({
  text,
  label,
  testId,
}) => {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const timer = setTimeout(() => setCopied(false), 2000);
    return () => clearTimeout(timer);
  }, [copied]);
  return (
    <Box sx={{ my: 1 }}>
      <Box
        component="pre"
        data-testid={testId}
        sx={{
          m: 0,
          p: 1.5,
          borderRadius: 1,
          bgcolor: 'action.hover',
          typography: 'mono',
          fontSize: '0.8125rem',
          whiteSpace: 'pre',
          overflowX: 'auto',
        }}
      >
        {text}
      </Box>
      <Button
        size="small"
        variant="outlined"
        startIcon={<CopyIcon />}
        sx={{ mt: 1 }}
        aria-label={label}
        onClick={() => {
          void navigator.clipboard?.writeText(text).then(() => setCopied(true));
        }}
      >
        {copied ? 'Copied' : 'Copy'}
      </Button>
    </Box>
  );
};

const Row: React.FC<{ label: string; children: React.ReactNode }> = ({ label, children }) => (
  <Box sx={{ display: 'flex', gap: 2, py: 0.5, flexWrap: 'wrap' }}>
    <Typography variant="body2" color="text.secondary" sx={{ minWidth: 140 }}>
      {label}
    </Typography>
    <Typography variant="body2" component="div">
      {children}
    </Typography>
  </Box>
);

export const Updates: React.FC = () => {
  const [data, setData] = useState<UpdateCheckResponse | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [refreshMessage, setRefreshMessage] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    updateCheckApi
      .get()
      .then((res) => {
        if (active) setData(res);
      })
      .catch((err: unknown) => {
        if (active) setLoadError(err instanceof Error ? err.message : 'The update status could not be loaded.');
      });
    return () => {
      active = false;
    };
  }, []);

  const checkNow = useCallback(async () => {
    setRefreshing(true);
    setRefreshMessage(null);
    try {
      setData(await updateCheckApi.refresh());
    } catch (err: unknown) {
      if (err instanceof ApiError && err.status === 429) {
        setRefreshMessage('A check ran a moment ago. Try again in a minute.');
      } else {
        setRefreshMessage(err instanceof Error ? err.message : 'The check could not run.');
      }
    } finally {
      setRefreshing(false);
    }
  }, []);

  if (loadError) {
    return (
      <Alert severity="error" data-testid="updates-load-error">
        {loadError}
      </Alert>
    );
  }
  if (!data) {
    return (
      <Box sx={{ display: 'flex', justifyContent: 'center', py: 4 }}>
        <CircularProgress aria-label="Loading update status" />
      </Box>
    );
  }

  const { status, reason } = updateStatus(data);
  const details = data.details ?? null;
  const latest = details?.latest_version ?? data.result?.latest_version ?? null;
  const env = details?.release_env ?? {};
  const envKeys = RELEASE_ENV_KEYS.filter((k) => env[k]);
  const envLines = envKeys.map((k) => `${k}=${env[k]}`).join('\n');
  const envComplete = envKeys.length === RELEASE_ENV_KEYS.length;
  const command = envComplete
    ? `scripts/upgrade.sh ${RELEASE_ENV_KEYS.map((k) => env[k]).join(' ')}`
    : null;
  const chip = STATUS_CHIP[status];

  return (
    <Box>
      <Box
        sx={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 2,
          flexWrap: 'wrap',
          mb: 2,
        }}
      >
        <Box>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.5 }}>
            <Typography variant="h6">Updates</Typography>
            <FeatureHint hint="updates" label="About Updates" />
          </Box>
          <Typography variant="body2" color="text.secondary">
            NETMapper shows new releases here. It does not install them: you
            run the upgrade on the server. One-click update is planned for a
            later version.
          </Typography>
        </Box>
        {data.enabled !== false && (
          <Button
            variant="outlined"
            startIcon={refreshing ? <CircularProgress size={16} /> : <RefreshIcon />}
            onClick={() => void checkNow()}
            disabled={refreshing}
          >
            Check now
          </Button>
        )}
      </Box>

      {refreshMessage && (
        <Alert severity="info" sx={{ mb: 2 }} data-testid="updates-refresh-message">
          {refreshMessage}
        </Alert>
      )}

      <Paper variant="outlined" sx={{ p: 2, mb: 2 }}>
        <Row label="Status">
          <Chip size="small" label={chip.label} color={chip.color} data-testid="updates-status" />
        </Row>
        <Row label="Current version">{data.current_version}</Row>
        <Row label="Latest version">{latest ?? 'unknown'}</Row>
        {details && <Row label="Release date">{formatDate(details.release_date)}</Row>}
        <Row label="Last checked">{data.checked_at ? formatDate(data.checked_at) : 'never'}</Row>
        {details && (
          <Row label="Release">
            <Link href={details.release_url} target="_blank" rel="noopener noreferrer">
              Release {details.latest_version} on GitHub
            </Link>
          </Row>
        )}
      </Paper>

      {status === 'off' && (
        <Alert severity="info" sx={{ mb: 2 }} data-testid="updates-off">
          The update check is off for this install. NETMapper does not contact
          GitHub or Docker Hub. See the upgrade guide for how to upgrade.
        </Alert>
      )}
      {status === 'failed' && (
        <Alert severity="error" sx={{ mb: 2 }} data-testid="updates-failed">
          <AlertTitle>The update check failed</AlertTitle>
          {reason}
        </Alert>
      )}
      {status === 'pending' && (
        <Alert severity="info" sx={{ mb: 2 }}>
          No check has finished yet. Use Check now, or wait for the daily check.
        </Alert>
      )}
      {status !== 'failed' && !details && data.details_error && (
        <Alert severity="warning" sx={{ mb: 2 }} data-testid="updates-details-error">
          The release details could not be loaded: {data.details_error}
        </Alert>
      )}

      {details?.breaking && details.is_newer && (
        <Alert severity="error" sx={{ mb: 2 }} data-testid="updates-breaking">
          <AlertTitle>This release has Breaking changes</AlertTitle>
          Read the upgrade notes in the release notes below before you
          upgrade. Some steps may be needed before or after upgrade.sh.
        </Alert>
      )}

      {details && details.is_newer && details.skipped_versions.length > 0 && (
        <Alert severity="warning" sx={{ mb: 2 }} data-testid="updates-skipped">
          <AlertTitle>You skip versions</AlertTitle>
          Between your version and {details.latest_version} there are more
          releases. Read the release notes of each one before you upgrade:{' '}
          {details.skipped_versions.map((v, i) => (
            <React.Fragment key={v}>
              {i > 0 && ', '}
              <Link href={`${RELEASE_TAG_URL}${v}`} target="_blank" rel="noopener noreferrer">
                {v}
              </Link>
            </React.Fragment>
          ))}
          .
          {!details.skipped_versions_complete && (
            <> The list may miss older versions. Check all releases on GitHub.</>
          )}
        </Alert>
      )}

      {status === 'available' && (
        <Paper variant="outlined" sx={{ p: 2, mb: 2 }} data-testid="updates-steps">
          <Typography variant="subtitle1" component="h3" sx={{ fontWeight: 600, mb: 1 }}>
            Upgrade steps
          </Typography>
          <Typography variant="body2" sx={{ mb: 1 }}>
            Run these on the server, in the directory with docker-compose.yml
            and .env.
          </Typography>
          <Box component="ol" sx={{ pl: 3, my: 0 }}>
            <li>
              <Typography variant="body2">
                Back up (<code>scripts/backup.sh</code>).
              </Typography>
            </li>
            <li>
              <Typography variant="body2">
                Run <code>scripts/upgrade.sh</code> with these values:
              </Typography>
              {envKeys.length > 0 && (
                <CodeBlock text={envLines} label="Copy the release.env values" testId="updates-release-env" />
              )}
              {command && (
                <>
                  <Typography variant="body2" sx={{ mt: 1 }}>
                    The same values as arguments:
                  </Typography>
                  <CodeBlock text={command} label="Copy the upgrade command" testId="updates-command" />
                </>
              )}
              {details?.release_env_error && (
                <Alert severity="warning" sx={{ mt: 1 }} data-testid="updates-env-error">
                  {details.release_env_error}
                </Alert>
              )}
              {!details && (
                <Alert severity="warning" sx={{ mt: 1 }}>
                  Take the four values from the release notes on GitHub.
                </Alert>
              )}
            </li>
          </Box>
        </Paper>
      )}

      <Box sx={{ display: 'flex', gap: 2, flexWrap: 'wrap', mb: 2 }}>
        <Link href={UPGRADE_GUIDE_HREF} sx={{ fontWeight: 600 }}>
          Upgrade guide
        </Link>
        <Link
          href={UPGRADE_GUIDE_ONLINE}
          target="_blank"
          rel="noopener noreferrer"
          sx={{ display: 'inline-flex', alignItems: 'center', gap: 0.5 }}
        >
          Open online
          <LaunchIcon fontSize="inherit" aria-hidden="true" />
        </Link>
      </Box>

      {details && details.release_notes && (
        <>
          <Divider sx={{ mb: 2 }} />
          <Typography variant="subtitle1" component="h3" sx={{ fontWeight: 600, mb: 1 }}>
            Release notes of {details.latest_version}
          </Typography>
          <Box data-testid="updates-notes">
            <MarkdownDoc
              source={details.release_notes}
              resolveLink={resolveNotesLink}
              resolveImage={resolveNotesImage}
            />
          </Box>
          {details.release_notes_truncated && (
            <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
              The notes are cut short here. Read them in full on GitHub.
            </Typography>
          )}
        </>
      )}
    </Box>
  );
};

export default Updates;
