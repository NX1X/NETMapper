// Read a query parameter from the hash route, e.g. '#/alerts?new=1'.
// useHashRoute strips the query when it picks the page, so pages read the
// raw hash for their filters.

export const getHashParam = (name: string): string | null => {
  const hash = window.location.hash;
  const qIndex = hash.indexOf('?');
  if (qIndex === -1) return null;
  const value = new URLSearchParams(hash.slice(qIndex + 1)).get(name);
  return value && value.trim() ? value.trim() : null;
};
