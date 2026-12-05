# Security

befog runs entirely in your process: it has no dependencies, makes no network calls and writes nothing except the files you ask the command line to write.

## What befog does and does not promise

- It finds data by format, checksum, context and field name. It can miss personal data with no recognisable shape, such as a name in the middle of a sentence. Treat it as a strong safety net, not a guarantee.
- `hash` and `fake` are keyed with HMAC-SHA256. Keep the `key` secret: with it, someone could test guesses against a hash. Without a key, a random one is made for each process.
- `mask()` keeps the original values in memory, in `entries` and the `restore` function, so they can be put back. Don't log or send them.
- The CLI never prints a found value in full, in text or JSON reports.

## Reporting a vulnerability

Please report security problems privately through [GitHub's private vulnerability reporting](https://github.com/ckgiri/befog/security/advisories/new), not in a public issue. You will get a reply within a few days.

A detection that leaves a common kind of personal data or a well-known secret format visible can be reported as a normal [detection issue](https://github.com/ckgiri/befog/issues/new?template=detection.yml), with a made-up sample. Report it privately if it affects how values are hidden: a fake or hash that can be reversed, or a mode that leaks the original.

## Supported versions

| Version | Supported |
| ------- | --------- |
| 1.x     | ✅        |
