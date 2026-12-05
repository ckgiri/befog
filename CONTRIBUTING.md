# Contributing to befog

Thanks for helping. Small, focused pull requests are the easiest to review.

**Never paste real personal data or real secrets** in issues, pull requests or tests. Use made-up values in the same format, or reserved ones (`example.com`, `+1 415 555 0123`, `192.0.2.1`).

## Good first contributions

- **A wrong detection.** befog flagged something harmless, or missed something real. Add the sample to the right list in [test/detect.test.js](test/detect.test.js) ("finds" or "leaves alone"), then fix the rule. Accuracy matters more than anything else here.
- **A secret format.** Add an entry to `KNOWN_SECRETS` in [src/detect.ts](src/detect.ts): the literal prefixes, a pattern that is as strict as the provider's format, and a link to the provider's docs in the pull request.
- **A field name.** Add it to `SUFFIX` (also matches longer names that end with it) or `EXACT` (only on its own) in [src/keys.ts](src/keys.ts).
- **A country format.** National IDs, phone formats and postcodes from your country, with a validator (checksum or structure) so they don't flag random numbers.
- **Recipes.** Integrations with loggers, frameworks and AI SDKs are welcome in [docs/recipes.md](docs/recipes.md).

## Project layout

- `src/detect.ts`: detectors, validators and the context rules that avoid false alarms. `findMatches` runs the detectors in order; earlier detectors win overlaps.
- `src/keys.ts`: field names and the kinds they imply.
- `src/engine.ts`: walks strings and objects and decides what to do with each value (mask, scan or vault).
- `src/mask.ts`: the four modes, including the fake value generators.
- `src/formats.ts`: HAR, CSV, NDJSON/logs and format detection.
- `src/sha256.ts`: a small SHA-256/HMAC so the library needs no Node APIs.
- `src/cli-run.ts`: the command line. It is the only file that may import `node:*` modules.
- `action.yml`: the GitHub Action. It is not part of the npm package.

## Setup

```sh
git clone https://github.com/ckgiri/befog.git
cd befog
npm install
npm test
```

Node 22 or newer is recommended for development. The package itself supports Node 20+.

## Checks

`npm run check` runs everything CI runs: lint, formatting, types, tests with coverage, and package checks. Run `npm run format` to fix formatting.

Tests live in `test/` and run against the built `dist/` through the package's own exports.

## Rules of thumb

- No runtime dependencies, and no `node:*` imports outside the CLI.
- Every new pattern needs a validator or context rule, and a "leaves alone" test with the look-alikes it must not flag.
- Large inputs must stay linear: avoid scanning the text again for each match.
- Never print or log a found value in full, in the CLI or in errors.

## Releasing

Maintainers: bump the version in `package.json`, add a CHANGELOG entry, commit, then push a tag `vX.Y.Z`. The release workflow checks, publishes to npm and creates the GitHub release. Then move the action tag: `git tag -f v1 && git push -f origin v1`, so `uses: ckgiri/befog@v1` gets the new version.
