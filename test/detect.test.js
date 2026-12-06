import assert from 'node:assert/strict';
import { createHmac, createHash } from 'node:crypto';
import { describe, it } from 'node:test';
import { scan, isCard, isIban, isJwt, isPhone, luhn } from '../dist/index.js';
import { hmacSha256, sha256, toHex } from '../dist/sha256.js';

const types = (text, options) => scan(text, options).map((f) => `${f.type}:${f.value}`);

describe('sha256 / hmac', () => {
  it('matches node:crypto for many lengths', () => {
    for (const length of [0, 1, 55, 56, 63, 64, 65, 119, 120, 1000]) {
      const data = 'x'.repeat(length);
      assert.equal(toHex(sha256(new TextEncoder().encode(data))), createHash('sha256').update(data).digest('hex'));
      assert.equal(toHex(hmacSha256('key', data)), createHmac('sha256', 'key').update(data).digest('hex'));
    }
    const longKey = 'k'.repeat(100);
    assert.equal(toHex(hmacSha256(longKey, 'm')), createHmac('sha256', longKey).update('m').digest('hex'));
  });
});

describe('validators', () => {
  it('luhn and cards', () => {
    assert.ok(luhn('4242424242424242'));
    assert.ok(!luhn('4242424242424241'));
    assert.ok(isCard('4242 4242 4242 4242'));
    assert.ok(isCard('378282246310005')); // Amex
    assert.ok(isCard('5555-5555-5555-4444'));
    assert.ok(!isCard('4242-4242 4242-4242'), 'mixed separators');
    assert.ok(!isCard('1234567812345670'), 'no known network prefix');
    assert.ok(!isCard('42424242'), 'too short');
  });
  it('iban', () => {
    assert.ok(isIban('DE89 3704 0044 0532 0130 00'));
    assert.ok(isIban('GB82WEST12345698765432'));
    assert.ok(!isIban('DE89 3704 0044 0532 0130 01'));
  });
  it('jwt', () => {
    assert.ok(isJwt('eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig'));
    assert.ok(!isJwt('eyJub3QiOiJqd3QifQ.eyJ4IjoxfQ.sig'));
    assert.ok(!isJwt('!!!.x.y'));
  });
  it('phone', () => {
    assert.ok(isPhone('+1 (415) 823-4567'));
    assert.ok(isPhone('+44 20 7946 0958'));
    assert.ok(isPhone('020 7946 0958'));
    assert.ok(isPhone('415.555.0100'));
    assert.ok(isPhone('07911 123456'), 'national number with trunk 0 in two groups');
    assert.ok(!isPhone('12345 678901'));
    assert.ok(!isPhone('2026-12-05'));
    assert.ok(!isPhone('12/05/2026'));
    assert.ok(!isPhone('4158234567'), 'bare digits are more often ids');
    assert.ok(!isPhone('1.2.3.4.5'));
    assert.ok(!isPhone('+1 (415 823-4567'), 'unbalanced parenthesis');
  });
});

describe('detection: finds', () => {
  it('emails', () => {
    assert.deepEqual(types('mail jane.doe+tag@sub.acme.co.uk now'), ['email:jane.doe+tag@sub.acme.co.uk']);
  });
  it('phones in several formats', () => {
    assert.deepEqual(types('call +1 (415) 823-4567 or 020 7946 0958 or +33 6 12 34 56 78'), [
      'phone:+1 (415) 823-4567',
      'phone:020 7946 0958',
      'phone:+33 6 12 34 56 78',
    ]);
  });
  it('cards, ibans and ssns', () => {
    assert.deepEqual(types('card 4242 4242 4242 4242, iban GB82WEST12345698765432, ssn 123-45-6789'), [
      'card:4242 4242 4242 4242',
      'iban:GB82WEST12345698765432',
      'ssn:123-45-6789',
    ]);
  });
  it('ipv4 and ipv6', () => {
    assert.deepEqual(types('from 203.45.67.89 and 2a03:2880:f12f:83:face:b00c::25de'), [
      'ip:203.45.67.89',
      'ip:2a03:2880:f12f:83:face:b00c::25de',
    ]);
  });
  it('known secret formats', () => {
    const text = [
      'AKIA' + 'IOSFODNN7EXAMPLE',
      'ghp_' + 'aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789',
      'sk-ant-' + 'api03-abcdefghijklmnopqrstuvwxyz',
      'sk_live_' + 'abcdefghijklmnop1234',
      'xoxb-' + '1234567890-abcdefghij',
      'AIza' + 'SyA1234567890abcdefghijklmnopqrstuv',
      'npm_' + 'abcdefghijklmnopqrstuvwxyz0123456789',
      'glpat-' + 'abcdefghij1234567890',
    ].join(' ');
    assert.equal(scan(text).filter((f) => f.type === 'secret').length, 8);
  });
  it('bearer and basic auth, url passwords, assignments', () => {
    assert.deepEqual(types('Authorization: Bearer abc.def-ghi_123'), ['secret:abc.def-ghi_123']);
    assert.deepEqual(types('Authorization: Basic dXNlcjpwYXNz'), ['secret:dXNlcjpwYXNz']);
    assert.deepEqual(types('postgres://admin:s3cret@db.example.com/app'), ['password:s3cret']);
    assert.deepEqual(types('password=hunter2 api_key: "abcd1234" token=xyz789'), [
      'password:hunter2',
      'secret:abcd1234',
      'secret:xyz789',
    ]);
    assert.deepEqual(types('{"password":"hunter2"}'), ['password:hunter2']);
    assert.deepEqual(types('AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY\nDB_PASSWORD=Xk9mP2q'), [
      'secret:wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY',
      'password:Xk9mP2q',
    ]);
  });
  it('jwt and private keys', () => {
    const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U';
    assert.deepEqual(types(`t=${jwt}`), [`jwt:${jwt}`]);
    const key = '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----';
    assert.deepEqual(types(`key:\n${key}\n`), [`private-key:${key}`]);
  });
  it('custom patterns', () => {
    const patterns = [{ type: 'employee-id', pattern: /EMP-\d{5}/, validate: (m) => !m.endsWith('00000') }];
    assert.deepEqual(types('EMP-12345 EMP-00000', { patterns }), ['employee-id:EMP-12345']);
  });
  it('reports line numbers for text', () => {
    const findings = scan('a\nb jane@acme.com\nc');
    assert.equal(findings[0].line, 2);
  });
});

describe('detection: leaves alone', () => {
  const clean = [
    'released 2026-12-05 at 10:30:45',
    'version 1.2.3.4 and v10.0.0.1',
    'Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36',
    'order 12345678 and invoice 4158234567',
    'localhost 127.0.0.1 and 0.0.0.0 and ::1',
    'docs 192.0.2.1 and 2001:db8::1',
    'password=true token=null secret: [SECRET]',
    'time 12:30:45 and ratio 3:4',
    'price 1,234.56 and 1 234 567',
    'the word authorization here',
    'function expand(token: string) {}',
    '      id-token: write',
    'password: ${{ secrets.DB_PASSWORD }} token=$GITHUB_TOKEN api_key=process.env.API_KEY secret=<your-secret>',
    '<path d="M8 0C3.58 0 0 3.58 0 8c0 1.08.58 1.23.82.72 1.21 2.2.82.64"/>',
    "icon: P('M12 2.8 4.5 5.6v6.1c0 4.6 3.1 8.4 7.5 9.6 4.4-1.2 7.5-5 7.5-9.6V5.6L12 2.8Z')",
    '{"token":"AI2Bot-DeepResearchEval"} {"token":"Channel3Bot"} {"token":"MyCentralAIScraperBot"}',
    'const seen = { token: new Map() }; const token = /^[\\w.-]+/.exec(value);',
    'The file contains nothing secret: just a contact address',
    'github-token:\n    description: Token used to post the comment.',
    "const pass = await cli(['-C', dir]);",
    '"prefixes": ["17.166.20.0/24", "2a03:2880::/32"]',
  ];
  for (const text of clean) {
    it(text, () => assert.deepEqual(types(text), []));
  }
  it('still finds generated values under ambiguous names', () => {
    assert.deepEqual(types('{"token":"a1b2c3d4e5"} token=Zq8xP2mN7vR4tY6wK1sB3'), [
      'secret:a1b2c3d4e5',
      'secret:Zq8xP2mN7vR4tY6wK1sB3',
    ]);
    assert.deepEqual(types('password: letmein'), ['password:letmein']);
  });

  it('private addresses only when asked', () => {
    assert.deepEqual(types('host 192.168.1.20'), ['ip:192.168.1.20']);
    assert.deepEqual(types('host 192.168.1.20', { privateIps: false }), []);
    assert.deepEqual(types('host 10.1.2.3 172.16.0.1 169.254.1.1', { privateIps: false }), []);
  });
  it('only and skip', () => {
    const text = 'jane@acme.com +1 415 823 4567';
    assert.deepEqual(types(text, { only: ['email'] }), ['email:jane@acme.com']);
    assert.deepEqual(types(text, { skip: ['email'] }), ['phone:+1 415 823 4567']);
  });
  it('allow list', () => {
    assert.deepEqual(types('support@acme.com and jane@acme.com', { allow: ['support@acme.com'] }), [
      'email:jane@acme.com',
    ]);
    assert.deepEqual(types('a@test.dev b@acme.com', { allow: [/@test\.dev$/] }), ['email:b@acme.com']);
  });
});
