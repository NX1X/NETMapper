// 44 px touch targets at phone width only (below the sm breakpoint).
// The theme already gives every button 44 px on a coarse pointer; this
// also covers a narrow window with a mouse and leaves desktop unchanged.

import type { Theme } from '@mui/material/styles';

export const phoneTouchTarget = (theme: Theme) => ({
  [theme.breakpoints.down('sm')]: { minHeight: 44 },
});
