/**
 * Email notification channel config, shared by the channel settings page
 * and the first-run wizard so both send the same keys.
 *
 * Canonical keys: smtp_host, smtp_port, smtp_from, to, use_tls, and
 * optionally username and password. The backend still reads the older
 * wizard keys (host, port, from_address) for rows stored before this change.
 */

export interface EmailChannelFields {
  smtp_host: string;
  smtp_port: number;
  smtp_from: string;
  /** Recipients, separated by commas or semicolons. */
  to: string;
  use_tls: boolean;
  username: string;
  password: string;
}

// Same loose rule as the backend: local part, "@", domain; no spaces or
// header separators. The SMTP server does the real check.
const ADDRESS_RE = /^[^@\s,;<>"]+@[^@\s,;<>"]+$/;

/** Split a recipient string into trimmed, non-empty addresses. */
export const parseRecipients = (value: string): string[] =>
  value
    .split(/[,;]/)
    .map((part) => part.trim())
    .filter((part) => part.length > 0);

/** Return an error message for the recipient field, or null when valid. */
export const recipientsError = (value: string): string | null => {
  const addresses = parseRecipients(value);
  if (addresses.length === 0) return 'At least one recipient is required';
  if (addresses.length > 50) return 'At most 50 recipients';
  const bad = addresses.find((a) => !ADDRESS_RE.test(a));
  return bad ? `Invalid address: ${bad}` : null;
};

const str = (v: unknown): string =>
  typeof v === 'string' ? v : typeof v === 'number' ? String(v) : '';

/**
 * Read a stored (masked) email config back into form fields. Accepts the
 * canonical keys and the older wizard keys. A masked password stays
 * masked: sent back unchanged, the backend keeps the stored value.
 */
export const emailFieldsFromConfig = (
  config: Record<string, unknown> | null | undefined,
): EmailChannelFields => {
  const c = config ?? {};
  const port = Number(c.smtp_port ?? c.port ?? 587);
  const to = Array.isArray(c.to)
    ? c.to.filter((v): v is string => typeof v === 'string').join(', ')
    : str(c.to);
  return {
    smtp_host: str(c.smtp_host ?? c.host),
    smtp_port: Number.isFinite(port) && port > 0 ? port : 587,
    smtp_from: str(c.smtp_from ?? c.from ?? c.from_address),
    to,
    use_tls: typeof c.use_tls === 'boolean' ? c.use_tls : true,
    username: str(c.username),
    password: str(c.password),
  };
};

/** Build the config object the backend expects for an email channel. */
export const buildEmailChannelConfig = (
  f: EmailChannelFields,
): Record<string, unknown> => {
  const obj: Record<string, unknown> = {
    smtp_host: f.smtp_host.trim(),
    smtp_port: f.smtp_port,
    smtp_from: f.smtp_from.trim(),
    to: parseRecipients(f.to).join(', '),
    use_tls: f.use_tls,
  };
  if (f.username) obj.username = f.username;
  if (f.password) obj.password = f.password;
  return obj;
};
