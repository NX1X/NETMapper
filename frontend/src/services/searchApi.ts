// searchApi - GET /search?q= for the command palette.
//
// The backend returns switches, devices, ports, VLANs and alerts that match
// q, grouped in that order. A group the user cannot read is left out.
// q is 2 to 100 characters; limit is per group (1 to 10).

import { request } from './client';

export type SearchHitType = 'switch' | 'device' | 'port' | 'vlan' | 'alert';

export interface SearchHit {
  type: SearchHitType;
  id: number | null;
  label: string;
  detail: string | null;
  switch_id: number | null;
  vlan: string | null;
  ip_address: string | null;
  mac_address: string | null;
  severity: string | null;
}

export interface SearchResponse {
  query: string;
  results: SearchHit[];
}

export const SEARCH_MIN_LENGTH = 2;
export const SEARCH_MAX_LENGTH = 100;

export const searchApi = {
  search: (q: string, signal?: AbortSignal, limit = 5): Promise<SearchResponse> =>
    request<SearchResponse>('/search', { params: { q, limit }, signal }),
};
