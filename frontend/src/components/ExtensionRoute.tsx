// The router's fallback: a page of an enabled extension, or "not found".
import { Suspense } from 'react';
import { Alert, Box, Button, CircularProgress } from '@mui/material';
import type { ExtensionContext, MergedExtensions } from '../extensions';

interface ExtensionRouteProps {
  pageId: string;
  ctx: ExtensionContext;
  extensions: MergedExtensions;
}

const Loading = () => (
  <Box sx={{ display: 'flex', justifyContent: 'center', p: 4 }}>
    <CircularProgress />
  </Box>
);

export function ExtensionRoute({ pageId, ctx, extensions }: ExtensionRouteProps) {
  const page = extensions.pages.find((p) => p.id === pageId);
  if (page) {
    return <Suspense fallback={<Loading />}>{page.render(ctx)}</Suspense>;
  }
  // The page may belong to an extension; wait for the list before deciding.
  if (extensions.status === 'pending') return <Loading />;
  return (
    <Alert
      severity="warning"
      data-testid="page-not-found"
      action={
        <Button color="inherit" size="small" onClick={() => ctx.navigate('dashboard')}>
          Go to Dashboard
        </Button>
      }
    >
      Page not found.
    </Alert>
  );
}
