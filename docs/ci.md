# befog in CI and Git hooks

`befog --check` reports personal data and secrets in files and folders, and exits with code `1` when it finds any. Values are never printed in full.

```sh
npx befog --check .
npx befog --check src config --exclude 'test/fixtures/**' --allow support@acme.com
npx befog --check . --json > befog-report.json
```

Folders are walked recursively, skipping `node_modules`, `.git`, `dist`, `build`, `coverage`, `.next`, `.nuxt`, `out`, `vendor`, `.cache`, lockfiles, minified files, source maps, binary files and files over 10 MB. A file named directly on the command line is always checked, unless it matches `--exclude`.

## Options for CI

| Option             | Use it for                                                                                                                                    |
| ------------------ | --------------------------------------------------------------------------------------------------------------------------------------------- |
| `--exclude <glob>` | Test fixtures, snapshots, generated files. Repeatable. `*` stays in one folder, `**` crosses folders, a pattern without `/` matches any name. |
| `--allow <value>`  | Values that are public on purpose: a support address, a demo key. Repeatable.                                                                 |
| `--skip <kinds>`   | Kinds you don't care about, e.g. `--skip ip` in infrastructure docs.                                                                          |
| `--only <kinds>`   | Check only some kinds, e.g. `--only secret,private-key,password` for a secrets-only check.                                                    |
| `--no-private-ips` | Ignore `10.x`, `192.168.x`, `172.16-31.x` and other private addresses.                                                                        |
| `--json`           | A machine-readable report: `{ total, files: [{ file, findings: [{ type, path, start, end, line, preview }] }] }`.                             |

## GitHub Actions

```yaml
name: befog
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
          paths: src config
          exclude: |
            test/fixtures/**
            *.snap
          allow: |
            support@acme.com
          skip: ip
```

| Input         | Default | Description                                         |
| ------------- | ------- | --------------------------------------------------- |
| `paths`       | `.`     | Files and folders, separated by spaces or new lines |
| `exclude`     |         | Globs to skip, one per line                         |
| `only`        |         | Only these kinds, comma separated                   |
| `skip`        |         | Ignore these kinds, comma separated                 |
| `allow`       |         | Values that are fine to commit, one per line        |
| `private-ips` | `true`  | Also report private network addresses               |
| `version`     | `1`     | befog version from npm                              |

Output: `found`, the number of items found. The step fails when anything is found, writes the report to the job summary, and marks each finding on the line where it is in the pull request's diff.

## GitLab CI

```yaml
befog:
  image: node:22
  script:
    - npx --yes befog@1 --check . --exclude 'test/fixtures/**'
```

## Any other CI

Every CI system can run a command and fail on a non-zero exit code:

```sh
npx --yes befog@1 --check .
```

## Before each commit

### lint-staged (with husky or simple-git-hooks)

```json
{
  "lint-staged": {
    "*": "befog --check"
  }
}
```

lint-staged passes the staged files to befog; binary files are skipped. Add `--exclude` patterns to the command for fixtures.

### pre-commit

```yaml
repos:
  - repo: https://github.com/ckgiri/befog
    rev: v1.0.0
    hooks:
      - id: befog
        args: [--exclude, 'test/fixtures/**']
```

## When a finding is not a problem

1. **Public on purpose** (a support address in the README): `--allow support@acme.com`, or a regular expression from the API (`allow: [/@acme\.com$/]`).
2. **Test data**: use reserved values that befog never flags, such as `jane@example.com`, `+1 415 555 0123` and `192.0.2.10`, or exclude the fixtures folder.
3. **Wrong detection**: please [report it](https://github.com/ckgiri/befog/issues/new?template=detection.yml) with a made-up sample in the same format.
