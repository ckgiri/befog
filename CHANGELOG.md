# Changelog

All notable changes to befog are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [semantic versioning](https://semver.org/).

## [Unreleased]

### Fixed

- An empty `--key` is now an error. Before, `--mode hash` then made hashes without a key, even when `BEFOG_KEY` was set.

## [1.0.0] - 2026-12-05

First public release.

### Added

- `befog(input, options)`: masks personal data and secrets in strings, objects and arrays, and returns a copy (the input is never changed). Circular references, numbers, symbol keys and `Error` objects (class, message, stack, `cause`) are handled.
- Detection by format: emails, phone numbers, cards (Luhn and network prefix), IBANs (checksum), US SSNs, IPv4 and IPv6 addresses, JWTs, private keys, passwords in URLs and assignments, `Bearer`/`Basic` credentials, and API keys from AWS, GitHub, GitLab, Slack, Stripe, OpenAI, Anthropic, Google, npm, SendGrid, Hugging Face, DigitalOcean and Shopify.
- Detection by field name (`password`, `apiKey`, `email`, `firstName`, `address.street`, `x-api-key`…), with normalised names, suffix matching and kinds passed down to nested values.
- Context rules that avoid false alarms: reserved example domains and fictional phone numbers, versions and browser user agents, CIDR ranges, SVG paths, secret references (`${{ secrets.X }}`, `$TOKEN`, `process.env.X`), type names and code.
- Four modes: `redact` (`[EMAIL]`), `partial` (`j***@acme.com`), `hash` (keyed HMAC-SHA256 tokens) and `fake` (realistic, valid, deterministic values in the same format).
- `mask()` and `restore()`: reversible placeholders (`[EMAIL_1]`) for AI prompts and other services.
- `scan()` and `scanContent()`: findings with paths, offsets and line numbers.
- File formats: text, JSON (indentation kept), NDJSON and logs, CSV (headers, delimiters, quoting and line endings kept) and HAR (headers, cookies, URLs, query strings, form posts, JSON/text/base64 bodies).
- Options: `only`, `skip`, `allow`, `sensitiveKeys`, custom `patterns`, `keys`, `privateIps`, and `createBefog()` to bind them once.
- `befog` command: clean files or stdin, `--write` in place, `--check` for CI with `--exclude`, `--allow`, `--json` and partial previews that never print a value in full.
- A GitHub Action (`uses: ckgiri/befog@v1`) with a job summary and annotations on the pull request diff, and a [pre-commit](https://pre-commit.com) hook.
- Runs in Node 20+, Bun, Deno, browsers and edge runtimes. Zero runtime dependencies.

[1.0.0]: https://github.com/ckgiri/befog/releases/tag/v1.0.0
