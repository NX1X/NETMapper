import { describe, expect, it } from 'vitest';
import {
  buildEmailChannelConfig,
  emailFieldsFromConfig,
  parseRecipients,
  recipientsError,
} from './emailChannel';

describe('emailChannel helpers', () => {
  it('parses recipients separated by commas or semicolons', () => {
    expect(parseRecipients(' a@b.c, d@e.f;g@h.i ,, ')).toEqual(['a@b.c', 'd@e.f', 'g@h.i']);
  });

  it('requires at least one valid recipient', () => {
    expect(recipientsError('')).toMatch(/at least one recipient/i);
    expect(recipientsError(' , ')).toMatch(/at least one recipient/i);
    expect(recipientsError('not-an-address')).toMatch(/invalid address/i);
    expect(recipientsError('admin@localhost')).toBeNull();
  });

  it('reads the older wizard keys back into the canonical fields', () => {
    expect(
      emailFieldsFromConfig({
        host: '10.0.0.25',
        port: 25,
        from_address: 'nm@example.com',
        to: ['a@b.c', 'd@e.f'],
        password: '***REDACTED***',
      }),
    ).toEqual({
      smtp_host: '10.0.0.25',
      smtp_port: 25,
      smtp_from: 'nm@example.com',
      to: 'a@b.c, d@e.f',
      use_tls: true,
      username: '',
      password: '***REDACTED***',
    });
  });

  it('builds the canonical config and leaves out empty credentials', () => {
    expect(
      buildEmailChannelConfig({
        smtp_host: ' smtp.example.com ',
        smtp_port: 465,
        smtp_from: 'nm@example.com',
        to: 'a@b.c;d@e.f',
        use_tls: false,
        username: '',
        password: '',
      }),
    ).toEqual({
      smtp_host: 'smtp.example.com',
      smtp_port: 465,
      smtp_from: 'nm@example.com',
      to: 'a@b.c, d@e.f',
      use_tls: false,
    });
  });
});
