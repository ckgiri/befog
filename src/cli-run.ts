import { readFileSync } from 'node:fs';
import { readdir, readFile, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { befogContent, scanContent } from './index.js';
import { createReplacer } from './mask.js';
import type { Finding, Format, Mode, Options } from './types.js';

const HELP = `befog: find and hide personal data and secrets

Usage
  befog <file>                 Print a cleaned copy of a file (text, JSON, NDJSON, CSV, HAR)
  befog <file> -o clean.har    Write the cleaned copy to a file
  befog <files...> --write     Clean files in place
  cat app.log | befog          Clean text from a pipe
  befog --check <paths...>     Report personal data in files and folders; exit 1 if any (for CI)

Options
  -m, --mode <mode>            redact (default) | partial | hash | fake
  -k, --key <secret>           Secret for hash and fake, so results match across runs (or BEFOG_KEY)
  -f, --format <format>        text | json | ndjson | csv | har (default: from file name and content)
  -o, --output <file>          Write the result here instead of printing it
  -w, --write                  Overwrite the input files
  -c, --check                  Only report what was found; exit code 1 when anything is found
      --json                   With --check: machine-readable report
      --only <kinds>           Only these kinds, comma separated (email,phone,card,iban,ssn,ip,jwt,secret,password,private-key...)
      --skip <kinds>           Ignore these kinds
      --allow <value>          Never mask this exact value (repeatable)
      --exclude <glob>         Skip matching files and folders, e.g. 'test/fixtures/**' or '*.snap' (repeatable)
      --no-keys                Do not mask by field name (password, email...), only by pattern
      --no-private-ips         Do not mask private addresses such as 10.0.0.1 and 192.168.0.1
  -h, --help                   Show this help
  -v, --version                Show the version

Exit codes: 0 ok · 1 --check found something · 2 usage or file error
Docs: https://github.com/ckgiri/befog#readme
`;

const MODES = new Set(['redact', 'partial', 'hash', 'fake']);
const FORMATS = new Set(['text', 'json', 'ndjson', 'csv', 'har']);
const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  'coverage',
  '.next',
  '.nuxt',
  'out',
  'vendor',
  '.cache',
]);
/** Generated files skipped while walking a folder (still checked when named): lockfiles, build caches, minified code, maps. */
const SKIP_FILES =
  /^(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|.*\.tsbuildinfo|.*\.min\.(?:js|css)|.*\.map)$/;
const MAX_FILE = 10 * 1024 * 1024;
/** Reports never print a found value in full. */
const preview = createReplacer('partial', undefined);

export interface CliIO {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  env: Record<string, string | undefined>;
  readStdin: () => Promise<string>;
}

class UsageError extends Error {}

function version(): string {
  const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as { version: string };
  return pkg.version;
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
  return Buffer.concat(chunks).toString('utf8');
}

/** Reads a text file; returns undefined for binary or very large files. */
async function readText(file: string): Promise<string | undefined> {
  const info = await stat(file);
  if (info.size > MAX_FILE) return undefined;
  const bytes = await readFile(file);
  // PowerShell's ">" writes UTF-16 LE with a byte order mark (and zero bytes, so check it before the binary test).
  const utf16 = bytes[0] === 0xff && bytes[1] === 0xfe;
  if (!utf16 && bytes.includes(0)) return undefined;
  const text = utf16 ? bytes.toString('utf16le') : bytes.toString('utf8');
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

/**
 * Turns an --exclude glob into a test on a path relative to the folder being walked.
 * `*` and `?` stay inside one folder, `**` crosses folders; a pattern without "/" matches any file or folder name.
 */
export function globMatcher(glob: string): (relative: string) => boolean {
  const pattern = glob.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/$/, '');
  let source = '';
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!;
    if (ch === '*' && pattern[i + 1] === '*') {
      const slash = pattern[i + 2] === '/';
      source += slash ? '(?:.*/)?' : '.*';
      i += slash ? 2 : 1;
    } else if (ch === '*') source += '[^/]*';
    else if (ch === '?') source += '[^/]';
    else source += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  const regex = new RegExp(`^${source}$`);
  const anyName = !pattern.includes('/');
  return (relative) => regex.test(relative) || (anyName && regex.test(relative.slice(relative.lastIndexOf('/') + 1)));
}

async function expand(paths: string[], exclude: string[] = []): Promise<string[]> {
  const files: string[] = [];
  const excluded = exclude.map(globMatcher);
  const walk = async (p: string, relative: string): Promise<void> => {
    if (relative && excluded.some((test) => test(relative))) return;
    const info = await stat(p).catch(() => {
      throw new UsageError(`Cannot read ${p}`);
    });
    if (!info.isDirectory()) {
      // A file named on the command line (lint-staged passes them one by one) is matched by its own path.
      const own = relative || p.replace(/\\/g, '/').replace(/^\.\//, '');
      if (!relative && excluded.some((test) => test(own))) return;
      files.push(p);
      return;
    }
    for (const entry of (await readdir(p, { withFileTypes: true })).sort((a, b) => a.name.localeCompare(b.name))) {
      if (entry.isDirectory() && SKIP_DIRS.has(entry.name)) continue;
      if (entry.isFile() && SKIP_FILES.test(entry.name)) continue;
      const child = relative ? `${relative}/${entry.name}` : entry.name;
      if (entry.isDirectory() || entry.isFile()) await walk(path.join(p, entry.name), child);
    }
  };
  for (const p of paths) await walk(p, '');
  return files;
}

function list(value: string | undefined): string[] | undefined {
  return value
    ?.split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? '' : 's'}`;
}

function where(file: string, f: Finding): string {
  if (f.line !== undefined) return `${file}:${f.line}`;
  return f.path.length > 0 ? `${file} ${f.path.join('.')}` : file;
}

/** Runs the CLI and returns the exit code. Separate from cli.ts so it can be tested in-process. */
export async function run(argv: string[], partialIO: Partial<CliIO> = {}): Promise<number> {
  const io: CliIO = {
    stdout: (text) => process.stdout.write(text),
    stderr: (text) => process.stderr.write(text),
    env: process.env,
    readStdin,
    ...partialIO,
  };

  try {
    const { values, positionals } = parseArgs({
      args: argv,
      allowPositionals: true,
      options: {
        mode: { type: 'string', short: 'm' },
        key: { type: 'string', short: 'k' },
        format: { type: 'string', short: 'f' },
        output: { type: 'string', short: 'o' },
        write: { type: 'boolean', short: 'w' },
        check: { type: 'boolean', short: 'c' },
        json: { type: 'boolean' },
        only: { type: 'string' },
        skip: { type: 'string' },
        allow: { type: 'string', multiple: true },
        exclude: { type: 'string', multiple: true },
        'no-keys': { type: 'boolean' },
        'no-private-ips': { type: 'boolean' },
        help: { type: 'boolean', short: 'h' },
        version: { type: 'boolean', short: 'v' },
      },
    });

    if (values.help) {
      io.stdout(HELP);
      return 0;
    }
    if (values.version) {
      io.stdout(`${version()}\n`);
      return 0;
    }

    if (values.mode !== undefined && !MODES.has(values.mode)) {
      throw new UsageError(`--mode must be redact, partial, hash or fake, got "${values.mode}"`);
    }
    if (values.format !== undefined && !FORMATS.has(values.format)) {
      throw new UsageError(`--format must be text, json, ndjson, csv or har, got "${values.format}"`);
    }
    if (values.output !== undefined && values.write) throw new UsageError('Use either --output or --write, not both.');

    // An unset shell variable gives an empty key. Hashes without a key can be found by guessing the values.
    if (values.key?.trim() === '') throw new UsageError('--key needs a value.');
    const key = values.key ?? io.env.BEFOG_KEY;
    const options: Options & { format?: Format } = {
      ...(values.mode ? { mode: values.mode as Mode } : {}),
      ...(key ? { key } : {}),
      ...(values.format ? { format: values.format as Format } : {}),
      ...(values.only ? { only: list(values.only) } : {}),
      ...(values.skip ? { skip: list(values.skip) } : {}),
      ...(values.allow ? { allow: values.allow } : {}),
      ...(values['no-keys'] ? { keys: false } : {}),
      ...(values['no-private-ips'] ? { privateIps: false } : {}),
    };

    const stdin = positionals.length === 0 || (positionals.length === 1 && positionals[0] === '-');

    // ------------------------------------------------------------ check
    if (values.check) {
      const sources = stdin
        ? [{ name: '<stdin>', content: await io.readStdin() }]
        : await Promise.all(
            (await expand(positionals, values.exclude)).map(async (file) => ({
              name: file,
              content: await readText(file),
            })),
          );
      const report: { file: string; findings: Finding[] }[] = [];
      for (const source of sources) {
        if (source.content === undefined) continue;
        let findings: Finding[];
        try {
          findings = scanContent(source.content, { ...options, filename: source.name }).findings;
        } catch {
          findings = scanContent(source.content, { ...options, filename: source.name, format: 'text' }).findings;
        }
        if (findings.length > 0) report.push({ file: source.name, findings });
      }
      const total = report.reduce((n, r) => n + r.findings.length, 0);
      if (values.json) {
        // Values are never printed in full, even in JSON: only a partial preview.
        const safe = report.map((r) => ({
          file: r.file,
          findings: r.findings.map(({ value, ...f }) => ({ ...f, preview: preview.replace(f.type, value) })),
        }));
        io.stdout(`${JSON.stringify({ total, files: safe }, null, 2)}\n`);
        return total > 0 ? 1 : 0;
      }
      if (total === 0) {
        io.stdout(`befog: no personal data or secrets found in ${plural(sources.length, 'file')}.\n`);
        return 0;
      }
      const counts = new Map<string, number>();
      for (const r of report) {
        for (const f of r.findings) {
          counts.set(f.type, (counts.get(f.type) ?? 0) + 1);
          io.stdout(`${where(r.file, f)}  ${f.type.padEnd(11)} ${preview.replace(f.type, f.value)}\n`);
        }
      }
      const summary = [...counts]
        .sort((a, b) => b[1] - a[1])
        .map(([type, n]) => `${n} ${type}`)
        .join(', ');
      io.stdout(`\nbefog: found ${plural(total, 'item')} in ${plural(report.length, 'file')} (${summary}).\n`);
      return 1;
    }

    // ------------------------------------------------------------ clean
    if (stdin) {
      const result = befogContent(await io.readStdin(), options);
      if (values.output) await writeFile(values.output, result.output);
      else io.stdout(result.output);
      return 0;
    }
    if (values['write']) {
      const files = await expand(positionals, values.exclude);
      let changed = 0;
      for (const file of files) {
        const content = await readText(file);
        if (content === undefined) continue;
        const { output } = befogContent(content, { ...options, filename: file });
        if (output !== content) {
          await writeFile(file, output);
          changed++;
          io.stderr(`befog: cleaned ${file}\n`);
        }
      }
      io.stderr(
        `befog: ${plural(changed, 'file')} changed, ${plural(files.length - changed, 'file')} already clean.\n`,
      );
      return 0;
    }
    if (positionals.length > 1)
      throw new UsageError('Several files: add --write to clean them in place, or --check to report.');
    const file = positionals[0]!;
    const content = await readText(file).catch(() => {
      throw new UsageError(`Cannot read ${file}`);
    });
    if (content === undefined) throw new UsageError(`${file} looks binary or is larger than 10 MB.`);
    const { output } = befogContent(content, { ...options, filename: file });
    if (values.output) await writeFile(values.output, output);
    else io.stdout(output);
    return 0;
  } catch (error) {
    const known =
      error instanceof UsageError ||
      error instanceof SyntaxError ||
      error instanceof TypeError ||
      (error as { code?: string }).code?.startsWith('ERR_PARSE_ARGS');
    io.stderr(`befog: ${known ? (error as Error).message : String((error as Error).stack ?? error)}\n`);
    return 2;
  }
}
