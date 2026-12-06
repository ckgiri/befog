import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import befogDefault, { befog, createBefog, isCard, isIban, kindForKey, mask, scan } from '../dist/index.js';

const sample = 'Email jane@acme.com, call +1 (415) 823-4567, card 4242 4242 4242 4242';

describe('modes', () => {
  it('redact (default)', () => {
    assert.equal(befog(sample), 'Email [EMAIL], call [PHONE], card [CARD]');
  });

  it('partial', () => {
    assert.equal(
      befog(sample, { mode: 'partial' }),
      'Email j***@acme.com, call +* (***) ***-*567, card **** **** **** 4242',
    );
    assert.equal(befog('DE89 3704 0044 0532 0130 00', { mode: 'partial' }), 'DE** **** **** **** **30 00');
    assert.equal(befog('203.45.67.89 2a03:2880::1', { mode: 'partial' }), '203.45.*.* 2a03:2880:****');
    assert.equal(befog('ghp_' + 'aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789', { mode: 'partial' }), 'ghp_****');
    assert.equal(befog('password=hunter2', { mode: 'partial' }), 'password=[PASSWORD]');
    assert.equal(befog('ssn 123-45-6789', { mode: 'partial' }), 'ssn ***-**-6789');
    assert.equal(befog({ firstName: 'Jane' }, { mode: 'partial' }).firstName, 'J***');
  });

  it('hash is stable for a key and normalises case and format', () => {
    const a = befog('jane@acme.com', { mode: 'hash', key: 'k' });
    assert.match(a, /^email_[0-9a-f]{10}$/);
    assert.equal(befog('JANE@acme.com', { mode: 'hash', key: 'k' }), a);
    assert.notEqual(befog('jane@acme.com', { mode: 'hash', key: 'other' }), a);
    assert.equal(
      befog('+1 415 823 4567', { mode: 'hash', key: 'k' }),
      befog('+1 (415) 823-4567', { mode: 'hash', key: 'k' }),
    );
  });

  it('hash is consistent within a process without a key', () => {
    assert.equal(befog('jane@acme.com', { mode: 'hash' }), befog('jane@acme.com', { mode: 'hash' }));
  });

  it('fake keeps formats valid and stable', () => {
    const out = befog(sample, { mode: 'fake', key: 'k' });
    assert.equal(out, befog(sample, { mode: 'fake', key: 'k' }));
    const [, email, phone, card] = /Email (\S+), call (.+), card (.+)$/.exec(out);
    assert.match(email, /^[a-z]+\.[a-z]+\d*@example\.(com|org|net)$/);
    assert.match(phone, /^\+1 \(\d{3}\) 555-01\d\d$/);
    assert.ok(isCard(card) && card.startsWith('4000 00'));
    const iban = befog('GB82 WEST 1234 5698 7654 32', { mode: 'fake', key: 'k' });
    assert.ok(isIban(iban) && iban.startsWith('GB'));
    assert.match(iban, /^GB\d\d [A-Z]{4} \d{4} \d{4} \d{4} \d\d$/, 'same shape: bank letters stay letters');
    for (const key of ['a', 'b', 'c', 'd', 'e', 'f']) {
      const fake = befog('GB82WEST12345698765432', { mode: 'fake', key });
      assert.deepEqual(
        scan(fake).map((f) => f.type),
        ['iban'],
        `a fake IBAN is one IBAN, never a card inside it (${fake})`,
      );
    }
    assert.match(befog('203.45.67.89', { mode: 'fake', key: 'k' }), /^(192\.0\.2|198\.51\.100|203\.0\.113)\.\d+$/);
    assert.match(befog('2a03:2880::1', { mode: 'fake', key: 'k' }), /^2001:db8:/);
    assert.match(befog('123-45-6789', { mode: 'fake', key: 'k' }), /^9\d\d-\d\d-\d{4}$/);
    assert.match(befog('020 7946 0958', { mode: 'fake', key: 'k' }), /^0\d\d \d{4} \d{4}$/);
    assert.match(befog('+44 20 7946 0958', { mode: 'fake', key: 'k' }), /^\+44 \d\d \d{4} \d{4}$/);
    assert.match(
      befog('sk-ant-' + 'api03-abcdefghijklmnopqrstuvwxyz', { mode: 'fake', key: 'k' }),
      /^sk-ant-[a-z]{3}\d\d-[a-z]{26}$/,
    );
    assert.match(befog('378282246310005', { mode: 'fake', key: 'k' }), /^378282\d{9}$/);
  });

  it('values that are entirely a known format win over the field-name exceptions', () => {
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlLXNpZ25hdHVyZQ';
    assert.deepEqual(befog({ token: jwt }), { token: '[JWT]' });
    assert.deepEqual(befog({ apiKey: 'x9F2.k3Lm.Qz81aB7c' }), { apiKey: '[SECRET]' });
    assert.deepEqual(befog({ token: 'config.auth.token' }), { token: 'config.auth.token' });
    const bcrypt = '$2b$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy';
    assert.deepEqual(befog({ passwordHash: bcrypt, password: '$DB_PASSWORD' }), {
      passwordHash: '[PASSWORD]',
      password: '$DB_PASSWORD',
    });
  });

  it('fake for field kinds', () => {
    const out = befog(
      {
        name: 'Jane Doe',
        email: 'jane@acme.com',
        username: 'jdoe',
        address: '1 Main Street, Springfield',
        zip: '90210',
        birthdate: '1990-04-12',
        dob: '12/04/1990',
        latitude: 52.52,
        password: 'hunter2',
        token: 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U',
        privateKey: '-----BEGIN PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END PRIVATE KEY-----',
      },
      { mode: 'fake', key: 'k' },
    );
    assert.match(out.name, /^[A-Z][a-z]+ [A-Z][a-z]+$/);
    assert.match(out.username, /^user\d{4}$/);
    assert.match(out.address, /^\d+ [A-Z][a-z]+ [A-Z][a-z]+$/);
    assert.match(out.zip, /^\d{5}$/);
    assert.match(out.birthdate, /^(19[5-9]\d|200[0-4])-\d\d-\d\d$/);
    assert.match(out.dob, /^\d\d\/\d\d\/\d{4}$/);
    assert.equal(typeof out.latitude, 'number');
    assert.equal(out.password.length, 7);
    assert.notEqual(out.password, 'hunter2');
    assert.match(out.token, /^eyJ[\w-]+\.eyJ[\w-]+\.[\w-]+$/);
    assert.match(out.privateKey, /^-----BEGIN PRIVATE KEY-----\n\w+\n-----END PRIVATE KEY-----$/);
  });

  it('the same value gets the same fake everywhere', () => {
    const out = befog({ a: 'jane@acme.com', b: ['x jane@acme.com y'] }, { mode: 'fake', key: 'k' });
    assert.equal(out.b[0], `x ${out.a} y`);
  });
});

describe('objects', () => {
  it('masks by field name and by pattern, without changing the input', () => {
    const input = {
      user: { id: 7, email: 'j@x.io', password: 'p', active: true, tokens_used: 5, note: 'call +1 415 823 4567' },
      headers: { 'X-Api-Key': 'abc', accept: 'json' },
      apiKey: 'abc',
      list: ['jane@acme.com', 3, null],
    };
    const copy = structuredClone(input);
    const out = befog(input);
    assert.deepEqual(input, copy);
    assert.deepEqual(out, {
      user: { id: 7, email: '[EMAIL]', password: '[PASSWORD]', active: true, tokens_used: 5, note: 'call [PHONE]' },
      headers: { 'X-Api-Key': '[SECRET]', accept: 'json' },
      apiKey: '[SECRET]',
      list: ['[EMAIL]', 3, null],
    });
  });

  it('nested objects under a sensitive field inherit its kind', () => {
    assert.deepEqual(befog({ address: { street: '1 Main St', city: 'Paris' } }), {
      address: { street: '[ADDRESS]', city: '[ADDRESS]' },
    });
  });

  it('"name" is only a person name in person-like records', () => {
    assert.deepEqual(befog({ product: { name: 'Widget' }, user: { name: 'Jane', email: 'j@x.io' } }), {
      product: { name: 'Widget' },
      user: { name: '[NAME]', email: '[EMAIL]' },
    });
  });

  it('numbers under sensitive keys', () => {
    assert.deepEqual(befog({ pin: 1234, phone: 4158234567, count: 3 }), {
      pin: '[SECRET]',
      phone: '[PHONE]',
      count: 3,
    });
    assert.equal(typeof befog({ phone: 4158234567 }, { mode: 'fake', key: 'k' }).phone, 'number');
    assert.equal(typeof befog({ phone: 4158234567n }, { mode: 'fake', key: 'k' }).phone, 'bigint');
    assert.deepEqual(befog({ pin: Number.NaN }), { pin: Number.NaN });
  });

  it('keys: false and sensitiveKeys', () => {
    assert.deepEqual(befog({ password: 'p', note: 'j@x.io' }, { keys: false }), { password: 'p', note: '[EMAIL]' });
    assert.deepEqual(befog({ customerRef: 'C-123', vat: 'x' }, { sensitiveKeys: { customer_ref: 'id', vat: true } }), {
      customerRef: '[ID]',
      vat: '[SECRET]',
    });
  });

  it('skip applies to field kinds too', () => {
    assert.deepEqual(befog({ email: 'j@x.io', password: 'p' }, { skip: ['email'] }), {
      email: 'j@x.io',
      password: '[PASSWORD]',
    });
  });

  it('masks errors, keeping their class', () => {
    class HttpError extends Error {
      status = 500;
    }
    const cause = new Error('db said bob@acme.io');
    const error = new HttpError('failed for jane@acme.com', { cause });
    const out = befog(error);
    assert.ok(out instanceof HttpError && out instanceof Error);
    assert.equal(out.message, 'failed for [EMAIL]');
    assert.ok(out.stack.startsWith('Error: failed for [EMAIL]'));
    assert.equal(out.status, 500);
    assert.equal(out.cause.message, 'db said [EMAIL]');
    assert.equal(error.message, 'failed for jane@acme.com', 'input untouched');
    assert.ok(!Object.keys(out).includes('message'), 'message stays non-enumerable');
  });

  it('keeps symbol keys (logger metadata) as they are', () => {
    const level = Symbol.for('level');
    const out = befog({ [level]: 'info', message: 'from jane@acme.com' });
    assert.equal(out[level], 'info');
    assert.equal(out.message, 'from [EMAIL]');
  });

  it('handles circular references, class instances and empty values', () => {
    const a = { email: 'j@x.io' };
    a.self = a;
    const out = befog(a);
    assert.equal(out.email, '[EMAIL]');
    assert.equal(out.self, out);
    const date = new Date(0);
    assert.equal(befog({ d: date }).d, date);
    assert.deepEqual(befog({ password: '' }), { password: '' });
    assert.equal(befog(undefined), undefined);
    assert.equal(befog(42), 42);
    const arr = [];
    arr.push(arr);
    const copy = befog(arr);
    assert.equal(copy[0], copy);
  });

  it('field names do not override what values clearly are', () => {
    assert.deepEqual(
      befog({
        robotsTxt: { token: 'AddSearchBot' },
        schema: { token: 'string', apiKey: '$API_KEY', password: '${{ secrets.DB }}' },
        session: { token: 'abc123' },
        apiKey: 'abc',
      }),
      {
        robotsTxt: { token: 'AddSearchBot' },
        schema: { token: 'string', apiKey: '$API_KEY', password: '${{ secrets.DB }}' },
        session: { token: '[SECRET]' },
        apiKey: '[SECRET]',
      },
    );
  });

  it('reserved example data is not personal data, so fakes are not flagged again', () => {
    assert.equal(
      befog('a@example.com b@x.test c@mail.example d@acme.com +1 415 555 0142'),
      'a@example.com b@x.test c@mail.example [EMAIL] +1 415 555 0142',
    );
    const fake = befog('jane@acme.com +1 415 823 4567', { mode: 'fake', key: 'k' });
    assert.equal(befog(fake), fake);
  });

  it('does not mask placeholders again', () => {
    assert.deepEqual(befog({ password: '[PASSWORD]' }), { password: '[PASSWORD]' });
  });
});

describe('kindForKey', () => {
  it('normalises and matches suffixes', () => {
    assert.equal(kindForKey('X-Api-Key'), 'secret');
    assert.equal(kindForKey('user_email'), 'email');
    assert.equal(kindForKey('refreshToken'), 'secret');
    assert.equal(kindForKey('client_ip_address'), 'ip');
    assert.equal(kindForKey('billingAddress'), 'address');
    assert.equal(kindForKey('pin'), 'secret');
    assert.equal(kindForKey('spin'), undefined);
    assert.equal(kindForKey('name'), undefined);
    assert.equal(kindForKey('maxTokens'), undefined);
    assert.equal(kindForKey('---'), undefined);
  });
});

describe('scan', () => {
  it('lists findings with paths', () => {
    const findings = scan({ users: [{ email: 'j@x.io', bio: 'call +1 415 823 4567' }] });
    assert.deepEqual(
      findings.map((f) => [f.type, f.path.join('.'), f.value]),
      [
        ['email', 'users.0.email', 'j@x.io'],
        ['phone', 'users.0.bio', '+1 415 823 4567'],
      ],
    );
    assert.equal(findings[1].start, 5);
  });
});

describe('mask and restore', () => {
  it('uses numbered placeholders and puts values back', () => {
    const { value, restore, entries } = mask(
      'Email jane@acme.com, JANE@acme.com and bob@acme.com, call +44 20 7946 0958',
    );
    assert.equal(value, 'Email [EMAIL_1], [EMAIL_1] and [EMAIL_2], call [PHONE_1]');
    assert.equal(entries.length, 3);
    assert.equal(
      restore('Done: wrote to [EMAIL_2] and [EMAIL_1]. [UNKNOWN_9]'),
      'Done: wrote to bob@acme.com and jane@acme.com. [UNKNOWN_9]',
    );
  });

  it('works on objects and restores objects', () => {
    const { value, restore } = mask({ to: 'jane@acme.com', body: 'hi' });
    assert.deepEqual(value, { to: '[EMAIL_1]', body: 'hi' });
    const reply = { messages: [{ text: 'sent to [EMAIL_1]' }], at: new Date(0), n: 1 };
    reply.self = reply;
    const restored = restore(reply);
    assert.equal(restored.messages[0].text, 'sent to jane@acme.com');
    assert.equal(restored.self, restored);
    assert.equal(restore(5), 5);
  });
});

describe('createBefog and default export', () => {
  it('binds options and shares the key', () => {
    const fog = createBefog({ mode: 'fake', key: 'shared' });
    const a = fog.befog('jane@acme.com');
    assert.equal(fog.befog({ email: 'jane@acme.com' }).email, a);
    assert.equal(fog.befog('jane@acme.com', { mode: 'redact' }), '[EMAIL]');
    assert.equal(fog.scan('jane@acme.com').length, 1);
    assert.equal(fog.mask('jane@acme.com').value, '[EMAIL_1]');
    assert.equal(fog.csv('email\njane@acme.com\n'), `email\n${a}\n`);
    assert.equal(fog.lines('jane@acme.com'), a);
    assert.equal(fog.content('jane@acme.com').output, a);
    assert.equal(typeof fog.har, 'function');
  });

  it('default export has helpers attached', () => {
    assert.equal(befogDefault, befog);
    assert.equal(befog.mask('a@b.io').value, '[EMAIL_1]');
    assert.equal(befog.scan('a@b.io').length, 1);
    assert.equal(befog.csv('email\na@b.io'), 'email\n[EMAIL]');
    assert.equal(befog.lines('a@b.io'), '[EMAIL]');
    assert.equal(befog.content('a@b.io').output, '[EMAIL]');
    assert.equal(typeof befog.har, 'function');
  });
});
