// Docs - the in-app guide viewer.
//
// Route: #/docs?path=<file under docs/>&section=<heading anchor>
//
// The image bundles the guides of its own version under /help/docs/
// (frontend/docs-bundle.ts), so this page works without internet access.
// "Open online" opens the same file on GitHub at the release tag of this
// build, or main for a dev build. The "?" hints and the help panel link
// here through data/page-help.ts.

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Alert,
  Box,
  Chip,
  CircularProgress,
  Link,
  List,
  ListItemButton,
  ListItemText,
  ListSubheader,
  Paper,
  Typography,
} from '@mui/material';
import {
  CheckCircleOutlined as CheckIcon,
  Launch as LaunchIcon,
} from '@mui/icons-material';
import { MarkdownDoc } from '../components/MarkdownDoc';
import { APP_VERSION } from '../appVersion';
import {
  BUNDLED_DOCS_MANIFEST,
  bundledDocUrl,
  inAppDocHref,
  isDocPath,
  onlineDocUrl,
} from '../data/page-help';
import {
  DEFAULT_DOC,
  parseDocsHash,
  resolveDocImage,
  resolveDocLink,
  type DocRoute,
} from '../utils/docLinks';

interface Manifest {
  docs: { path: string; title: string }[];
  images: string[];
}

function useDocRoute(): DocRoute {
  const [hash, setHash] = useState(() => window.location.hash);
  useEffect(() => {
    const onChange = () => setHash(window.location.hash);
    window.addEventListener('hashchange', onChange);
    return () => window.removeEventListener('hashchange', onChange);
  }, []);
  return useMemo(() => parseDocsHash(hash), [hash]);
}

function groupName(path: string): string {
  const slash = path.indexOf('/');
  if (slash === -1) return 'Guides';
  const folder = path.slice(0, slash);
  return folder.charAt(0).toUpperCase() + folder.slice(1);
}

export const Docs: React.FC = () => {
  const { path, section } = useDocRoute();
  const [manifest, setManifest] = useState<Manifest | null>(null);
  const [manifestError, setManifestError] = useState<string | null>(null);
  const [loaded, setLoaded] = useState<{ path: string; text?: string; error?: string } | null>(
    null,
  );

  useEffect(() => {
    const controller = new AbortController();
    fetch(BUNDLED_DOCS_MANIFEST, { credentials: 'same-origin', signal: controller.signal })
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json() as Promise<Manifest>;
      })
      .then((data) =>
        setManifest({
          docs: Array.isArray(data.docs) ? data.docs : [],
          images: Array.isArray(data.images) ? data.images : [],
        }),
      )
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        setManifestError(
          `The guides are not part of this build (${err instanceof Error ? err.message : 'error'}). Use "Open online".`,
        );
      });
    return () => controller.abort();
  }, []);

  const bundledDocs = useMemo(() => new Set(manifest?.docs.map((d) => d.path) ?? []), [manifest]);
  const bundledImages = useMemo(() => new Set(manifest?.images ?? []), [manifest]);
  const known = manifest !== null && isDocPath(path) && bundledDocs.has(path);

  useEffect(() => {
    if (!known) return;
    const controller = new AbortController();
    fetch(bundledDocUrl(path), { credentials: 'same-origin', signal: controller.signal })
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.text();
      })
      .then((text) => setLoaded({ path, text }))
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        setLoaded({
          path,
          error: `Could not load the guide (${err instanceof Error ? err.message : 'error'}).`,
        });
      });
    return () => controller.abort();
  }, [known, path]);

  const current = loaded?.path === path ? loaded : null;
  const source = current?.text ?? null;
  let error: string | null = manifestError;
  if (!error && manifest && !known) error = 'This guide is not in this version of NETMapper.';
  if (!error && current?.error) error = current.error;

  // Scroll to the section once the guide is on screen.
  useEffect(() => {
    if (source === null) return;
    const target = section ? document.getElementById(section) : null;
    if (target && typeof target.scrollIntoView === 'function') target.scrollIntoView();
    else if (!section && typeof window.scrollTo === 'function') {
      try {
        window.scrollTo(0, 0);
      } catch {
        // jsdom does not implement scrollTo.
      }
    }
  }, [source, section]);

  const resolveLink = useCallback(
    (href: string) => resolveDocLink(path, href, bundledDocs),
    [path, bundledDocs],
  );
  const resolveImage = useCallback(
    (src: string) => resolveDocImage(path, src, bundledImages),
    [path, bundledImages],
  );

  const groups = useMemo(() => {
    const map = new Map<string, { path: string; title: string }[]>();
    // The user guide first, then the rest in manifest (path) order.
    const docs = [...(manifest?.docs ?? [])].sort(
      (a, b) => Number(b.path === DEFAULT_DOC) - Number(a.path === DEFAULT_DOC),
    );
    for (const doc of docs) {
      const name = groupName(doc.path);
      if (!map.has(name)) map.set(name, []);
      map.get(name)!.push(doc);
    }
    return [...map.entries()];
  }, [manifest]);

  const onlineHref = onlineDocUrl({ path: isDocPath(path) ? path : DEFAULT_DOC, anchor: section });

  return (
    <Box>
      <Box
        sx={{
          display: 'flex',
          flexWrap: 'wrap',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 1.5,
          mb: 2,
        }}
      >
        <Typography variant="h4" component="h1">
          Guides
        </Typography>
        <Box sx={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 2 }}>
          <Chip
            icon={<CheckIcon />}
            color="primary"
            variant="outlined"
            label={`Guides for NETMapper ${APP_VERSION} (this install)`}
            data-testid="docs-version-chip"
          />
          <Link
            href={onlineHref}
            target="_blank"
            rel="noopener noreferrer"
            sx={{ display: 'inline-flex', alignItems: 'center', gap: 0.5, fontWeight: 600 }}
          >
            Open online
            <LaunchIcon fontSize="inherit" aria-hidden="true" />
          </Link>
        </Box>
      </Box>

      <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 3, alignItems: 'flex-start' }}>
        <Paper
          component="nav"
          aria-label="Guides"
          variant="outlined"
          sx={{ flex: '1 1 220px', maxWidth: { md: 260 }, maxHeight: { md: '75vh' }, overflowY: 'auto' }}
        >
          {groups.map(([name, docs]) => (
            <List
              key={name}
              dense
              subheader={
                <ListSubheader component="div" disableSticky>
                  {name}
                </ListSubheader>
              }
            >
              {docs.map((doc) => (
                <ListItemButton
                  key={doc.path}
                  component="a"
                  href={inAppDocHref({ path: doc.path })}
                  selected={doc.path === path}
                  aria-current={doc.path === path ? 'page' : undefined}
                >
                  <ListItemText primary={doc.title} />
                </ListItemButton>
              ))}
            </List>
          ))}
        </Paper>

        <Paper
          component="article"
          variant="outlined"
          sx={{ flex: '999 1 480px', minWidth: 0, maxWidth: 860, p: { xs: 2, sm: 4 } }}
        >
          {error && (
            <Alert severity="warning" sx={{ mb: 2 }}>
              {error}
            </Alert>
          )}
          {!error && source === null && (
            <Box sx={{ display: 'flex', justifyContent: 'center', py: 4 }}>
              <CircularProgress aria-label="Loading the guide" />
            </Box>
          )}
          {source !== null && (
            <MarkdownDoc source={source} resolveLink={resolveLink} resolveImage={resolveImage} />
          )}
        </Paper>
      </Box>
    </Box>
  );
};

export default Docs;
