// The first-run guide state, from FirstRunGuideProvider (App.tsx).
// Returns null outside the provider, so callers hide their guide controls.

import { useContext } from 'react';
import {
  FirstRunGuideContext,
  type FirstRunGuideState,
} from '../contexts/firstRunGuideContextValue';

export const useFirstRunGuide = (): FirstRunGuideState | null => useContext(FirstRunGuideContext);
