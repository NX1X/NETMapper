// useDensity - the signed-in user's table density (Comfortable / Compact).
// useDensityUser - tells the density store who is signed in.

import { useEffect, useSyncExternalStore } from 'react';
import {
  getDensity,
  setDensity,
  setDensityUser,
  subscribeDensity,
} from '../services/densityStore';
import type { Density } from '../theme/density';

export function useDensity(): [Density, (density: Density) => void] {
  const density = useSyncExternalStore(subscribeDensity, getDensity, getDensity);
  return [density, setDensity];
}

/** Load the density of `username`; back to the default when it goes away. */
export function useDensityUser(username: string | undefined): void {
  useEffect(() => {
    setDensityUser(username ?? null);
    return () => setDensityUser(null);
  }, [username]);
}
