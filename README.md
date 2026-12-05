<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/ckgiri/befog/main/assets/logo-dark.svg">
  <img src="https://raw.githubusercontent.com/ckgiri/befog/main/assets/logo.svg" alt="befog logo" width="96" height="96">
</picture>

# befog

### Hide personal data and secrets before they leak

Mask emails, phone numbers, cards, IBANs, API keys and tokens in text, objects, logs, CSV and HAR files.<br>
Send prompts to an AI model with placeholders, and put the real values back in the answer.

[![npm version](https://img.shields.io/npm/v/befog?color=cb3837&logo=npm)](https://www.npmjs.com/package/befog)
[![npm downloads](https://img.shields.io/npm/dm/befog?color=blue)](https://www.npmjs.com/package/befog)
[![CI](https://github.com/ckgiri/befog/actions/workflows/ci.yml/badge.svg)](https://github.com/ckgiri/befog/actions/workflows/ci.yml)
![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**redact** · **partial** · **hash** · **fake** · **reversible for AI** · **logs** · **CSV** · **HAR** · **CI check**

[Quick start](#-quick-start) · [What it finds](#-what-it-finds) · [Modes](#-modes) · [AI prompts](#-ai-prompts-mask-and-restore) · [Files and CLI](#-files-and-the-command-line) · [CI](#-stop-leaks-in-ci) · [API](#-api) · [FAQ](#-faq)

⭐ **Star this repo** if it helps &nbsp;·&nbsp; 🎯 **[Report a wrong detection](https://github.com/ckgiri/befog/issues/new?template=detection.yml)** &nbsp;·&nbsp; 💖 **[Sponsor](#-sponsors)**

</div>

---

## 💡 What is befog?

One function that finds personal data and secrets in anything you give it, and hides them:

```js
import befog from 'befog';

befog('Refund for jane.doe@gmail.com, +1 415 823 4567, card 4242 4242 4242 4242');
// 'Refund for [EMAIL], [PHONE], card [CARD]'

befog({ user: { email: 'jane.doe@gmail.com', password: 'hunter2', plan: 'pro' }, apiKey: 'sk_live_51HxYz...' });
// { user: { email: '[EMAIL]', password: '[PASSWORD]', plan: 'pro' }, apiKey: '[SECRET]' }
```

It works the same on a log line, an API response, an error report, a CSV export or a browser HAR file, and it runs everywhere JavaScript runs: Node, Bun, Deno, browsers and edge functions. No dependencies, no network calls, no model to download.

## 🎯 Why use it?

Personal data leaks through the boring paths: a debug log, an error tracker, a support ticket with a HAR file attached, a prompt pasted into an AI model, a fixture committed to Git. befog is one small tool for all of them.

|                          | What you get                                                                                                    |
| ------------------------ | --------------------------------------------------------------------------------------------------------------- |
| 🔍 **Finds it**          | Emails, phones, cards, IBANs, SSNs, IPs, JWTs, API keys from 14 providers, passwords, private keys.             |
| 🏷️ **Reads field names** | `password`, `email`, `x-api-key`, `firstName`, `address.street`… are masked whatever their value looks like.    |
| 🎭 **Four ways to hide** | Labels, partial (`j***@gmail.com`), stable hashes for joining data, or realistic fakes in the same format.      |
| 🤖 **Reversible for AI** | `mask()` swaps values for `[EMAIL_1]`, and `restore()` puts them back in the model's answer.                    |
| 📄 **Understands files** | JSON keeps its indentation, CSV its quoting, logs their lines; HAR headers, cookies and bodies are all cleaned. |
| 🚦 **Guards CI**         | `befog --check` and a GitHub Action fail the build when personal data or secrets are committed.                 |
| ✅ **Few false alarms**  | Checksums for cards and IBANs, and context for the rest: versions, SVG paths, `example.com`, `$SECRET` refs.    |

### How it fits with other tools

| Tool                                                                                                          | Finds                                   | Use it for                                                     |
| ------------------------------------------------------------------------------------------------------------- | --------------------------------------- | -------------------------------------------------------------- |
| **befog**                                                                                                     | Personal data and secrets, in JS        | Masking data in apps, logs, prompts, files and CI              |
| [Microsoft Presidio](https://github.com/microsoft/presidio)                                                   | Personal data, with NLP models (Python) | Names and places in free text, if you can run a Python service |
| [Gitleaks](https://github.com/gitleaks/gitleaks), [TruffleHog](https://github.com/trufflesecurity/trufflehog) | Secrets in Git history                  | Scanning repositories and history for leaked credentials       |
| Logger redaction (`pino` `redact`, …)                                                                         | Fields you list by path                 | Removing known fields; befog also catches values in free text  |

befog does not use machine learning, so it will not find a name in the middle of a sentence ("I am Maria Garcia"). It finds names in fields (`name`, `firstName`, CSV headers) and everything with a recognisable format, anywhere.

## 🚀 Quick start

```sh
npm install befog
```

```js
import befog, { scan, mask } from 'befog';

befog(anything); // a masked copy: strings, objects, arrays (the input is never changed)
scan(anything); // what was found and where, without changing anything
const { value, restore } = mask(prompt); // reversible placeholders for AI and other services
```

Or without installing, on a file:

```sh
npx befog app.log > clean.log
npx befog --check .
```

Needs Node.js 20+ (or Bun, Deno, a modern browser). ESM only, fully typed.

## 🔍 What it finds

**By format**, anywhere in a string:

| Kind          | Examples                                                                                                                                                                          | How false alarms are avoided                                                                    |
| ------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| `email`       | `jane.doe+tag@sub.acme.co.uk`                                                                                                                                                     | `example.com`, `.test`, `.invalid` and other reserved domains skipped                           |
| `phone`       | `+1 (415) 823-4567`, `020 7946 0958`, `07911 123456`                                                                                                                              | Needs separators; dates, times and fictional 555-01xx numbers skipped                           |
| `card`        | `4242 4242 4242 4242`, `378282246310005`                                                                                                                                          | Luhn checksum and a known card network prefix                                                   |
| `iban`        | `DE89 3704 0044 0532 0130 00`                                                                                                                                                     | ISO 7064 checksum                                                                               |
| `ssn`         | `123-45-6789`                                                                                                                                                                     | Invalid areas (000, 666, 9xx) skipped                                                           |
| `ip`          | `203.45.67.89`, `2a03:2880:f12f:83:face:b00c::25de`                                                                                                                               | Versions, `Chrome/131.0.0.0`, CIDR ranges, SVG paths, documentation ranges skipped              |
| `jwt`         | `eyJhbGciOi...`                                                                                                                                                                   | Header must decode to JSON with `alg` or `typ`                                                  |
| `secret`      | AWS, GitHub, GitLab, Slack, Stripe, OpenAI, Anthropic, Google, npm, SendGrid, Hugging Face, DigitalOcean, Shopify keys; `Bearer` and `Basic` credentials; `api_key=…`, `token: …` | `${{ secrets.X }}`, `$TOKEN`, `process.env.X`, `<your-key>`, types like `token: string` skipped |
| `password`    | `password=…`, `DB_PASSWORD=…`, `postgres://user:pass@host`                                                                                                                        | Same as secrets                                                                                 |
| `private-key` | `-----BEGIN RSA PRIVATE KEY----- …`                                                                                                                                               |                                                                                                 |

**By field name**, in objects, JSON, CSV headers, HAR headers, query strings and form fields: `password`, `token`, `apiKey`, `secret`, `authorization`, `cookie`, `email`, `phone`, `mobile`, `ssn`, `passport`, `cardNumber`, `cvv`, `iban`, `accountNumber`, `address`, `street`, `postcode`, `dob`, `birthDate`, `firstName`, `lastName`, `username`, `ipAddress`, `lat`/`lng` and more. Names are normalised, so `X-Api-Key`, `api_key` and `apiKey` are the same, and longer names ending with one count too (`billing_email`, `refreshToken`). A plain `name` only counts in records that also hold other personal data, so `{ name: 'pro-plan' }` is left alone. Nested values inherit: everything inside `address: { … }` is an address.

Add your own field names and patterns:

```js
befog(data, {
  sensitiveKeys: { employeeNo: 'id', internalNote: true }, // true means "secret"
  patterns: [{ type: 'order-id', pattern: /\bORD-\d{8}\b/g }], // → [ORDER_ID]
  allow: ['support@acme.com', /@acme\.com$/], // never masked
  skip: ['ip'], // or only: ['email', 'phone']
});
```

## 🎭 Modes

```js
const text = 'jane.doe@gmail.com, +1 415 823 4567, card 4242 4242 4242 4242, from 203.45.67.89';
befog(text, { mode, key: 'demo-key' }); // mode: 'redact' | 'partial' | 'hash' | 'fake'
```

| Mode               | Output                                                                                    | Good for                                    |
| ------------------ | ----------------------------------------------------------------------------------------- | ------------------------------------------- |
| `redact` (default) | `[EMAIL], [PHONE], card [CARD], from [IP]`                                                | Logs, error reports, sharing                |
| `partial`          | `j***@gmail.com, +* *** *** *567, card **** **** **** 4242, from 203.45.*.*`              | Support tools, where a hint helps           |
| `hash`             | `email_0c4c5f2519, phone_2b580a9734, card card_edbc2f474b, from ip_226d40d435`            | Analytics and joins: same input, same token |
| `fake`             | `quinn.meyer8@example.org, +1 948 555 0135, card 4000 0033 6040 7387, from 203.0.113.143` | Test data and demos that still look real    |

**Fakes are safe and valid.** Cards pass the Luhn check but use test ranges, IBANs have valid check digits, phones use the fictional 555-01xx range or keep the original shape, IPs come from documentation ranges, emails use the reserved `example.com`, `.org` and `.net` domains, and secrets keep their prefix (`ghp_…`, `sk_live_…`) so code that checks formats still works. Fake emails, phones, IPs and SSNs come from reserved ranges, so befog does not flag them again.

**Stable results across runs:** `hash` and `fake` are keyed with HMAC-SHA256. Pass a `key` (or set `BEFOG_KEY` for the CLI) to get the same output every time; without one, a random key is made when befog loads, so results only match within one process. Keep the key secret: with it, someone could test guesses against a hash.

## 🤖 AI prompts: mask and restore

Send customer messages, tickets or documents to a model without sending the personal data, then put it back in the answer:

```js
import { mask } from 'befog';

const { value, restore, entries } = mask(
  'Email jane.doe@gmail.com and copy bob@acme.io about invoice 4242 4242 4242 4242',
);
// value: 'Email [EMAIL_1] and copy [EMAIL_2] about invoice [CARD_1]'

const answer = await llm(`Draft a short reply. ${value}`);
// 'Done: I wrote to [EMAIL_1] and copied [EMAIL_2].'

restore(answer);
// 'Done: I wrote to jane.doe@gmail.com and copied bob@acme.io.'
```

The same value always gets the same placeholder, so the model can still tell people apart. `restore` works on strings and on objects (for structured output or tool calls), and `entries` lists every placeholder with its value. Keep `entries` on your side: it is the data you are protecting.

## 📄 Files and the command line

```js
import { befogHar, befogCsv, befogLines, befogContent } from 'befog';

befogHar(har); // HAR object or JSON text
befogCsv(csv); // columns judged by header, every cell scanned, quoting kept
befogLines(log); // logs and NDJSON: JSON lines as objects, others as text
befogContent(text, { filename: 'export.csv' }); // detects the format: text, JSON, NDJSON, CSV or HAR
```

**HAR files** (from the browser's Network tab) are cleaned the way a support team needs: `Authorization` and other credential headers keep their scheme (`Bearer [SECRET]`), cookies keep their names (`session=[SECRET]; theme=dark`), tokens are removed from URLs, query strings, redirects and form posts, and JSON, text and base64 response bodies are cleaned. Images and other binary content are left alone.

**JSON** keeps its indentation, **CSV** keeps its delimiter (comma, semicolon or tab), quoting and line endings, and **logs** keep every line in place.

### Command line

```sh
befog app.log                    # print a cleaned copy
befog export.har -o clean.har    # write it to a file
befog data/*.json --write        # clean files in place
cat app.log | befog              # from a pipe
befog users.csv --mode fake --key "$BEFOG_KEY" > fixture.csv
befog --check src test           # report what was found; exit 1 if anything is
```

```
src/config.ts:12  secret      ghp_****
test/fixtures/user.json 0.email  email       j***@gmail.com

befog: found 2 items in 2 files (1 secret, 1 email).
```

Reports never print a value in full. Folders are walked recursively, skipping `node_modules`, `.git`, build output, lockfiles, minified files, source maps and binary files. Run `befog --help` for every option: `--mode`, `--key`, `--format`, `--only`, `--skip`, `--allow`, `--exclude`, `--no-keys`, `--no-private-ips`, `--json`.

Exit codes: `0` ok, `1` `--check` found something, `2` usage or file error.

## 🚦 Stop leaks in CI

A GitHub Action that fails the build, writes a summary and marks each finding on the pull request's diff:

```yaml
on: pull_request
permissions:
  contents: read
jobs:
  befog:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: ckgiri/befog@v1
        with:
          exclude: |
            test/fixtures/**
            *.snap
          allow: support@acme.com
```

Inputs: `paths`, `exclude`, `only`, `skip`, `allow`, `private-ips`, `version`. Output: `found`. Other CI systems and a pre-commit hook: [docs/ci.md](docs/ci.md).

## 🧩 Recipes

**Logs.** Mask every log call, objects, messages and errors, before it is written:

```js
import pino from 'pino';
import { createBefog } from 'befog';

const fog = createBefog();
const logger = pino({
  hooks: {
    logMethod(args, method) {
      return method.apply(
        this,
        args.map((arg) => fog.befog(arg)),
      );
    },
  },
});

logger.info({ user: { email: 'jane@acme.com' } }, 'login for bob@acme.io');
// {"level":30,...,"user":{"email":"[EMAIL]"},"msg":"login for [EMAIL]"}
```

**Error reports.** With Sentry, mask events before they leave the app:

```js
Sentry.init({ dsn, beforeSend: (event) => befog(event) });
```

**API responses in tests and snapshots:** `expect(befog(response, { mode: 'fake', key: 'test' })).toMatchSnapshot()` gives stable, realistic snapshots with no real data.

More recipes (Express, Winston, browser, Cloudflare Workers, database exports): [docs/recipes.md](docs/recipes.md).

## 🔌 API

| Function                       | Returns                                                                    |
| ------------------------------ | -------------------------------------------------------------------------- |
| `befog(input, options?)`       | A masked copy of a string, object or array. Default export.                |
| `scan(input, options?)`        | `Finding[]`: `{ type, value, path, start, end, line? }`                    |
| `mask(input, options?)`        | `{ value, restore, entries }` with placeholders like `[EMAIL_1]`           |
| `befogHar(har, options?)`      | The cleaned HAR, as an object or JSON text (same as the input)             |
| `befogCsv(csv, options?)`      | Cleaned CSV text                                                           |
| `befogLines(text, options?)`   | Cleaned logs or NDJSON                                                     |
| `befogContent(text, options?)` | `{ output, format }` for any supported format                              |
| `scanContent(text, options?)`  | `{ findings, format }`, with line numbers                                  |
| `createBefog(defaults)`        | All of the above with options bound once (a shared `key`, extra patterns…) |

Options: `mode`, `key`, `only`, `skip`, `allow`, `keys` (field names, default `true`), `sensitiveKeys`, `patterns`, `privateIps` (default `true`). The validators `isCard`, `isIban`, `isJwt`, `isPhone`, `luhn`, and `kindForKey` and `detectFormat`, are exported too.

Objects are copied, never changed. Numbers stay numbers where the mask allows it (a fake phone), circular references are kept, errors are copied with their class and a masked message and stack, and `Date`, `Map` and other class instances are passed through untouched.

## ❓ FAQ

<details>
<summary><b>Is it enough for GDPR, HIPAA or PCI DSS compliance?</b></summary>

No tool makes you compliant on its own. befog is a strong safety net that removes most personal data and secrets from logs, files and prompts, but it works on patterns and field names: it can miss data with no recognisable format (a name in a sentence, a free-text address). Use it alongside not collecting what you don't need.

</details>

<details>
<summary><b>Does it send my data anywhere?</b></summary>

No. befog has no dependencies and makes no network calls. Everything runs in your process, which is also why it works offline, in browsers and in edge functions.

</details>

<details>
<summary><b>How fast is it?</b></summary>

Several megabytes of text per second on a laptop, in one thread. Each detector first checks for a cheap hint (an `@` for emails, `eyJ` for JWTs) and skips text that cannot match, and large inputs with many findings stay linear.

</details>

<details>
<summary><b>It flagged something harmless, or missed something.</b></summary>

Use `allow` for values that are fine (`allow: ['support@acme.com', /@acme\.com$/]`), `skip` for kinds you don't care about, and `--exclude` for test fixtures. Then please [open a detection issue](https://github.com/ckgiri/befog/issues/new?template=detection.yml) with a made-up sample in the same format: accuracy is what this project cares about most.

</details>

<details>
<summary><b>Why are names in plain text not found?</b></summary>

Finding names reliably needs a language model, which would mean megabytes of downloads, slow starts and a Python or WASM runtime. befog finds names where data says what it is (fields, headers, columns) and stays small enough to run in every log call. For names in free text, run [Presidio](https://github.com/microsoft/presidio) as a service next to it.

</details>

<details>
<summary><b>Can the fakes or hashes be reversed?</b></summary>

Not without your `key`. Both are HMAC-SHA256 of the value, so they are stable but one-way. Only `mask()` is reversible, and only through the `restore` function and `entries` it returns to you.

</details>

## 🤝 Contributing

New secret formats, field names, country formats and, most of all, wrong detections with a sample are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

### Contributors

<a href="https://github.com/ckgiri/befog/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=ckgiri/befog" alt="Contributors" />
</a>

## 💖 Sponsors

befog is free and always will be. Sponsorships pay for new formats, more countries and fast fixes for wrong detections.

|                          | Who                                     | You get                                                                          |
| ------------------------ | --------------------------------------- | -------------------------------------------------------------------------------- |
| ☕ **Individuals**       | Any amount, monthly or one-time         | Our thanks, a sponsor badge on your GitHub profile, and your name in this README |
| 🚀 **Companies**         | Teams that handle personal data         | Your logo in this README, with a link to your website                            |
| 🏛️ **Founding sponsors** | The first companies to back the project | A large logo at the top of this README, and a say in the roadmap                 |

**[Become a sponsor →](https://github.com/sponsors/ckgiri)**

## License

[MIT](LICENSE)
