import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { befogContent, befogCsv, befogHar, befogLines, detectFormat, scanContent } from '../dist/index.js';

const b64 = (text) => Buffer.from(text).toString('base64');
const unb64 = (text) => Buffer.from(text, 'base64').toString('utf8');

function har() {
  return {
    log: {
      version: '1.2',
      creator: { name: 'test', version: '1' },
      pages: [{ title: 'https://acme.com/reset?token=abc123xyz' }, { id: 'no-title' }, 'junk'],
      entries: [
        {
          comment: 'from jane@acme.com',
          request: {
            method: 'POST',
            url: 'https://api.acme.com/login?email=jane%40acme.com&lang=en&flag#frag',
            headers: [
              { name: 'Authorization', value: 'Bearer secret-token-123456' },
              { name: 'Proxy-Authorization', value: 'raw-credential' },
              { name: 'Cookie', value: 'session=abc123; theme=dark; flag' },
              { name: 'X-Forwarded-For', value: '203.45.67.89' },
              { name: 'User-Agent', value: 'Mozilla/5.0' },
              { name: 'broken' },
            ],
            cookies: [{ name: 'session', value: 'abc123' }, { name: 'empty', value: '' }, null],
            queryString: [
              { name: 'email', value: 'jane@acme.com' },
              { name: 'lang', value: 'en' },
            ],
            postData: {
              mimeType: 'application/json',
              text: '{"email":"jane@acme.com","password":"hunter2","plan":"pro"}',
            },
          },
          response: {
            status: 302,
            headers: [{ name: 'Set-Cookie', value: 'sid=xyz789; Path=/; HttpOnly' }],
            cookies: [{ name: 'sid', value: 'xyz789' }],
            content: {
              mimeType: 'application/json',
              text: b64('{"user":{"phone":"+1 415 823 4567"}}'),
              encoding: 'base64',
            },
            redirectURL: 'https://acme.com/home?session_id=s3ss10n',
          },
        },
        {
          request: {
            url: 'https://acme.com/form',
            headers: [],
            postData: {
              mimeType: 'application/x-www-form-urlencoded',
              text: 'user=jane%40acme.com&password=p%40ss&x=1',
              params: [{ name: 'password', value: 'p@ss' }],
            },
          },
          response: { headers: [], content: { mimeType: 'image/png', text: 'iVBORw0KGgo=', encoding: 'base64' } },
        },
        {
          request: { url: 'https://acme.com/raw', postData: { mimeType: 'text/plain', text: 'call +44 20 7946 0958' } },
          response: { content: { mimeType: 'text/html', text: '<p>jane@acme.com</p>' } },
        },
        {
          request: {
            url: 'https://acme.com/bad',
            postData: { mimeType: 'application/json', text: '{not json jane@acme.com' },
          },
          response: { content: { mimeType: 'application/json', text: '!!not-base64!!', encoding: 'base64' } },
        },
        'not an entry',
      ],
    },
  };
}

describe('HAR', () => {
  it('cleans headers, cookies, URLs, bodies and base64 content', () => {
    const input = har();
    const out = befogHar(input);
    assert.notEqual(out, input);
    assert.equal(input.log.entries[0].request.headers[0].value, 'Bearer secret-token-123456', 'input untouched');

    assert.equal(out.log.pages[0].title, 'https://acme.com/reset?token=%5BSECRET%5D');
    const [e0, e1, e2, e3] = out.log.entries;
    assert.equal(e0.comment, 'from [EMAIL]');
    assert.equal(e0.request.url, 'https://api.acme.com/login?email=%5BEMAIL%5D&lang=en&flag#frag');
    assert.deepEqual(
      e0.request.headers.map((h) => h.value),
      ['Bearer [SECRET]', '[SECRET]', 'session=[SECRET]; theme=dark; flag', '[IP]', 'Mozilla/5.0', undefined],
    );
    assert.equal(e0.request.cookies[0].value, '[SECRET]');
    assert.equal(e0.request.cookies[1].value, '');
    assert.deepEqual(
      e0.request.queryString.map((q) => q.value),
      ['[EMAIL]', 'en'],
    );
    assert.deepEqual(JSON.parse(e0.request.postData.text), { email: '[EMAIL]', password: '[PASSWORD]', plan: 'pro' });
    assert.equal(e0.response.headers[0].value, 'sid=[SECRET]; Path=/; HttpOnly');
    assert.equal(e0.response.cookies[0].value, '[SECRET]');
    assert.deepEqual(JSON.parse(unb64(e0.response.content.text)), { user: { phone: '[PHONE]' } });
    assert.equal(e0.response.redirectURL, 'https://acme.com/home?session_id=%5BSECRET%5D');

    assert.equal(e1.request.postData.text, 'user=%5BEMAIL%5D&password=%5BPASSWORD%5D&x=1');
    assert.equal(e1.request.postData.params[0].value, '[PASSWORD]');
    assert.equal(e1.response.content.text, 'iVBORw0KGgo=', 'binary content untouched');

    assert.equal(e2.request.postData.text, 'call [PHONE]');
    assert.equal(e2.response.content.text, '<p>[EMAIL]</p>');

    assert.equal(e3.request.postData.text, '{not json [EMAIL]');
    assert.equal(e3.response.content.text, '!!not-base64!!');
  });

  it('accepts and returns JSON text, keeping pretty printing', () => {
    const text = JSON.stringify(har(), null, 2);
    const out = befogHar(text);
    assert.equal(typeof out, 'string');
    assert.ok(out.includes('\n  "log"'));
    assert.ok(!out.includes('hunter2'));
    assert.ok(!befogHar(JSON.stringify(har())).includes('\n'));
  });

  it('modes apply to HAR content', () => {
    const out = befogHar(har(), { mode: 'partial' });
    assert.equal(out.log.entries[0].request.queryString[0].value, 'j***@acme.com');
  });

  it('rejects input that is not a HAR', () => {
    assert.throws(() => befogHar({ hello: 1 }), /Not a HAR file/);
  });

  it('a HAR without entries or log is left as is', () => {
    assert.deepEqual(befogHar({ log: { entries: [] } }), { log: { entries: [] } });
  });
});

describe('CSV', () => {
  it('uses headers, scans cells and keeps quoting', () => {
    const csv =
      'id,name,email,notes\n1,Jane Doe,jane@acme.com,"VIP, card 4242 4242 4242 4242"\n2,"Roe, John",,"said ""hi"""\n';
    assert.equal(
      befogCsv(csv),
      'id,name,email,notes\n1,[NAME],[EMAIL],"VIP, card [CARD]"\n2,"[NAME]",,"said ""hi"""\n',
    );
  });

  it('detects semicolons, tabs and CRLF, keeps the last line without newline', () => {
    assert.equal(befogCsv('email;phone\r\njane@acme.com;+1 415 823 4567'), 'email;phone\r\n[EMAIL];[PHONE]');
    assert.equal(befogCsv('note\tx\nhi jane@acme.com\t1'), 'note\tx\nhi [EMAIL]\t1');
  });

  it('multi-line quoted cells and line numbers', () => {
    const csv = 'note,email\n"line one\nline two",a@b.io\nx,c@d.io\n';
    const { findings } = scanContent(csv, { format: 'csv' });
    assert.deepEqual(
      findings.map((f) => [f.line, f.path.join('.')]),
      [
        [2, '1.email'],
        [4, '2.email'],
      ],
    );
    assert.equal(befogCsv('a,b\n"x\r\ny",jane@acme.com\n'), 'a,b\n"x\r\ny",[EMAIL]\n');
  });

  it('empty input', () => {
    assert.equal(befogCsv(''), '');
  });
});

describe('lines (logs and NDJSON)', () => {
  it('masks JSON lines as objects and other lines as text', () => {
    const text = 'INFO user=jane@acme.com\n  {"card":"4242424242424242","n":1}\n{broken jane@acme.com\r\n';
    assert.equal(befogLines(text), 'INFO user=[EMAIL]\n  {"card":"[CARD]","n":1}\n{broken [EMAIL]\r\n');
  });

  it('numbers findings by line', () => {
    const { findings } = scanContent('ok\n{"email":"a@b.io"}\nc@d.io', { format: 'ndjson' });
    assert.deepEqual(
      findings.map((f) => [f.line, f.type]),
      [
        [2, 'email'],
        [3, 'email'],
      ],
    );
  });
});

describe('formats', () => {
  it('detects formats from names and content', () => {
    assert.equal(detectFormat('x', 'a.har'), 'har');
    assert.equal(detectFormat('x', 'a.CSV'), 'csv');
    assert.equal(detectFormat('x', 'a.tsv'), 'csv');
    assert.equal(detectFormat('x', 'a.jsonl'), 'ndjson');
    assert.equal(detectFormat('x', 'a.ndjson'), 'ndjson');
    assert.equal(detectFormat(JSON.stringify(har())), 'har');
    assert.equal(detectFormat('{"a":1}'), 'json');
    assert.equal(detectFormat('[1,2]', 'data.json'), 'json');
    assert.equal(detectFormat('{"a":1}\n{"b":2}\n'), 'ndjson');
    assert.equal(detectFormat('{oops\nplain'), 'text');
    assert.equal(detectFormat('hello'), 'text');
  });

  it('befogContent handles each format and keeps JSON indentation', () => {
    const json = '{\n    "user": {\n        "email": "jane@acme.com"\n    }\n}\n';
    assert.deepEqual(befogContent(json), {
      output: '{\n    "user": {\n        "email": "[EMAIL]"\n    }\n}\n',
      format: 'json',
    });
    assert.equal(befogContent('{\n\t"email": "a@b.io"\n}').output, '{\n\t"email": "[EMAIL]"\n}');
    assert.equal(befogContent('{"email":"a@b.io"}').output, '{"email":"[EMAIL]"}');
    assert.equal(befogContent(JSON.stringify(har())).format, 'har');
    assert.equal(befogContent('email\na@b.io', { filename: 'x.csv' }).output, 'email\n[EMAIL]');
    assert.equal(befogContent('a@b.io', { format: 'ndjson' }).output, '[EMAIL]');
    assert.equal(befogContent('hi a@b.io').output, 'hi [EMAIL]');
  });

  it('scanContent reports findings and the format', () => {
    const result = scanContent(JSON.stringify(har()));
    assert.equal(result.format, 'har');
    assert.ok(result.findings.length > 10);
    assert.ok(result.findings.every((f) => Array.isArray(f.path)));
  });
});
