import type { Engine } from './engine.js';
import { normaliseKey, personKinds, SECRET_HEADERS } from './keys.js';
import type { Format } from './types.js';

type Path = (string | number)[];
type Json = Record<string, unknown>;

const isObject = (value: unknown): value is Json =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** Masks one value whose field name may say what it is, falling back to pattern detection. */
function named(engine: Engine, name: string, value: string, path: Path): string {
  const kind = engine.kindFor(name);
  return kind ? (engine.value(value, path, kind) as string) : engine.text(value, path);
}

// ---------------------------------------------------------------- URLs and forms

function decode(text: string): string {
  try {
    return decodeURIComponent(text.replace(/\+/g, ' '));
  } catch {
    return text;
  }
}

/** Masks values in "a=1&b=2", keeping untouched pairs byte for byte. */
function maskQuery(engine: Engine, query: string, path: Path): string {
  return query
    .split('&')
    .map((pair, i) => {
      const eq = pair.indexOf('=');
      if (eq < 0) return pair;
      const name = decode(pair.slice(0, eq));
      const raw = pair.slice(eq + 1);
      const value = decode(raw);
      const masked = named(engine, name, value, [...path, i, name]);
      return masked === value ? pair : `${pair.slice(0, eq)}=${encodeURIComponent(masked)}`;
    })
    .join('&');
}

export function maskUrl(engine: Engine, url: string, path: Path): string {
  const hash = url.indexOf('#');
  const fragment = hash >= 0 ? url.slice(hash) : '';
  const rest = hash >= 0 ? url.slice(0, hash) : url;
  const q = rest.indexOf('?');
  if (q < 0) return engine.text(rest, path) + fragment;
  return `${engine.text(rest.slice(0, q), path)}?${maskQuery(engine, rest.slice(q + 1), path)}${fragment}`;
}

// ---------------------------------------------------------------- bodies

function maskBody(engine: Engine, text: string, mimeType: string, path: Path): string {
  const mime = mimeType.toLowerCase();
  if (mime.includes('json')) {
    try {
      const parsed = JSON.parse(text) as unknown;
      return JSON.stringify(engine.value(parsed, path), null, text.includes('\n') ? 2 : undefined);
    } catch {
      // not valid JSON after all: treat it as text
    }
  }
  if (mime.includes('x-www-form-urlencoded')) return maskQuery(engine, text, path);
  return engine.text(text, path);
}

const TEXTUAL = /json|text|xml|javascript|html|x-www-form-urlencoded|csv|yaml|graphql/i;

function fromBase64(text: string): string {
  return new TextDecoder().decode(Uint8Array.from(atob(text), (c) => c.charCodeAt(0)));
}

function toBase64(text: string): string {
  let binary = '';
  for (const byte of new TextEncoder().encode(text)) binary += String.fromCharCode(byte);
  return btoa(binary);
}

// ---------------------------------------------------------------- HAR

function maskHeader(engine: Engine, name: string, value: string, path: Path): string {
  const key = normaliseKey(name);
  if (!SECRET_HEADERS.has(key)) return named(engine, name, value, path);
  if (key === 'cookie') {
    // "a=1; b=2": keep cookie names, hide every value
    return value
      .split(/;\s*/)
      .map((pair) => {
        const eq = pair.indexOf('=');
        return eq < 0 ? pair : `${pair.slice(0, eq)}=${engine.value(pair.slice(eq + 1), path, 'secret') as string}`;
      })
      .join('; ');
  }
  if (key === 'setcookie') {
    // "id=abc; Path=/; HttpOnly": only the first pair is the cookie value
    return value.replace(
      /^([^=;]+=)([^;]*)/,
      (_, n: string, v: string) => n + (v ? (engine.value(v, path, 'secret') as string) : v),
    );
  }
  const scheme = /^(Bearer|Basic|Token|Digest|Negotiate|Bot)\s+(.+)$/i.exec(value);
  if (scheme) return `${scheme[1]} ${engine.credential(scheme[2]!, path)}`;
  return engine.credential(value, path);
}

function maskNameValues(engine: Engine, list: unknown, path: Path, header = false): void {
  if (!Array.isArray(list)) return;
  list.forEach((item: unknown, i) => {
    if (!isObject(item) || typeof item.name !== 'string' || typeof item.value !== 'string') return;
    item.value = header
      ? maskHeader(engine, item.name, item.value, [...path, i, 'value'])
      : named(engine, item.name, item.value, [...path, i, 'value']);
  });
}

function maskCookies(engine: Engine, list: unknown, path: Path): void {
  if (!Array.isArray(list)) return;
  list.forEach((item: unknown, i) => {
    if (isObject(item) && typeof item.value === 'string' && item.value) {
      item.value = engine.value(item.value, [...path, i, 'value'], 'secret');
    }
  });
}

function maskContent(engine: Engine, content: Json, mimeType: string, path: Path): void {
  if (typeof content.text !== 'string' || !content.text) return;
  if (content.encoding === 'base64') {
    if (!TEXTUAL.test(mimeType)) return; // images, fonts and other binary data are left alone
    try {
      const decoded = fromBase64(content.text);
      const masked = maskBody(engine, decoded, mimeType, path);
      if (masked !== decoded) content.text = toBase64(masked);
    } catch {
      // not valid base64: leave it
    }
    return;
  }
  content.text = maskBody(engine, content.text, mimeType, path);
}

/** Cleans a HAR (HTTP Archive) object in place. Works on a copy made by the caller. */
export function maskHar(engine: Engine, har: Json): void {
  const log = isObject(har.log) ? har.log : undefined;
  if (!log) return;
  if (Array.isArray(log.pages)) {
    log.pages.forEach((page: unknown, i) => {
      if (isObject(page) && typeof page.title === 'string')
        page.title = maskUrl(engine, page.title, ['log', 'pages', i, 'title']);
    });
  }
  if (!Array.isArray(log.entries)) return;
  log.entries.forEach((entry: unknown, i) => {
    if (!isObject(entry)) return;
    const base: Path = ['log', 'entries', i];
    const request = isObject(entry.request) ? entry.request : undefined;
    const response = isObject(entry.response) ? entry.response : undefined;
    if (request) {
      if (typeof request.url === 'string') request.url = maskUrl(engine, request.url, [...base, 'request', 'url']);
      maskNameValues(engine, request.headers, [...base, 'request', 'headers'], true);
      maskCookies(engine, request.cookies, [...base, 'request', 'cookies']);
      maskNameValues(engine, request.queryString, [...base, 'request', 'queryString']);
      const post = isObject(request.postData) ? request.postData : undefined;
      if (post) {
        const mime = typeof post.mimeType === 'string' ? post.mimeType : '';
        if (typeof post.text === 'string' && post.text)
          post.text = maskBody(engine, post.text, mime, [...base, 'request', 'postData', 'text']);
        maskNameValues(engine, post.params, [...base, 'request', 'postData', 'params']);
      }
    }
    if (response) {
      maskNameValues(engine, response.headers, [...base, 'response', 'headers'], true);
      maskCookies(engine, response.cookies, [...base, 'response', 'cookies']);
      if (typeof response.redirectURL === 'string' && response.redirectURL) {
        response.redirectURL = maskUrl(engine, response.redirectURL, [...base, 'response', 'redirectURL']);
      }
      const content = isObject(response.content) ? response.content : undefined;
      if (content) {
        maskContent(engine, content, typeof content.mimeType === 'string' ? content.mimeType : '', [
          ...base,
          'response',
          'content',
          'text',
        ]);
      }
    }
    if (typeof entry.comment === 'string') entry.comment = engine.text(entry.comment, [...base, 'comment']);
  });
}

export function isHar(value: unknown): boolean {
  return isObject(value) && isObject(value.log) && Array.isArray(value.log.entries);
}

// ---------------------------------------------------------------- CSV

interface CsvCell {
  value: string;
  quoted: boolean;
}

function detectDelimiter(text: string): string {
  const firstLine = text.slice(0, text.search(/\r?\n|$/));
  let best = ',';
  let bestCount = 0;
  for (const candidate of [',', ';', '\t', '|']) {
    const count = firstLine.split(candidate).length - 1;
    if (count > bestCount) {
      best = candidate;
      bestCount = count;
    }
  }
  return best;
}

/** RFC 4180 parser that remembers which cells were quoted and the line each row starts on. */
function parseCsv(text: string, delimiter: string): { rows: CsvCell[][]; lines: number[] } {
  const rows: CsvCell[][] = [];
  const lines: number[] = [];
  let row: CsvCell[] = [];
  let cell = '';
  let quoted = false;
  let inQuotes = false;
  let line = 1;
  let rowLine = 1;
  const endCell = () => {
    row.push({ value: cell, quoted });
    cell = '';
    quoted = false;
  };
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!;
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') {
          cell += '"';
          i++;
        } else inQuotes = false;
      } else {
        if (ch === '\n') line++;
        cell += ch;
      }
    } else if (ch === '"' && cell === '') {
      inQuotes = true;
      quoted = true;
    } else if (ch === delimiter) {
      endCell();
    } else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && text[i + 1] === '\n') i++;
      endCell();
      rows.push(row);
      lines.push(rowLine);
      row = [];
      line++;
      rowLine = line;
    } else {
      cell += ch;
    }
  }
  if (cell !== '' || quoted || row.length > 0) {
    endCell();
    rows.push(row);
    lines.push(rowLine);
  }
  return { rows, lines };
}

export function maskCsv(engine: Engine, text: string): string {
  const delimiter = detectDelimiter(text);
  const newline = /\r?\n/.exec(text)?.[0] ?? '\n'; // from the header line, not from inside a quoted cell
  const { rows, lines } = parseCsv(text, delimiter);
  if (rows.length === 0) return text;
  const header = rows[0]!.map((c) => c.value);
  const kinds = personKinds(header, (name) => engine.kindFor(name));
  const out = rows.map((row, r) =>
    row
      .map((cell, c) => {
        let value = cell.value;
        if (r > 0 && value !== '') {
          const before = engine.findings.length;
          const kind = kinds[c];
          value = kind
            ? (engine.value(value, [r, header[c] ?? c], kind) as string)
            : engine.text(value, [r, header[c] ?? c]);
          for (const f of engine.findings.slice(before)) f.line = lines[r]!;
        }
        const needsQuotes = cell.quoted || value.includes(delimiter) || /["\r\n]/.test(value);
        return needsQuotes ? `"${value.replace(/"/g, '""')}"` : value;
      })
      .join(delimiter),
  );
  return out.join(newline) + (/\r?\n$/.test(text) ? newline : '');
}

// ---------------------------------------------------------------- lines (logs, NDJSON)

export function maskLines(engine: Engine, text: string): string {
  const parts = text.split(/(\r?\n)/);
  let line = 1;
  return parts
    .map((part, i) => {
      if (i % 2 === 1) return part; // line endings
      const n = line++;
      const trimmed = part.trim();
      if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
        try {
          const parsed = JSON.parse(trimmed) as unknown;
          const before = engine.findings.length;
          const masked = JSON.stringify(engine.value(parsed, []));
          for (const f of engine.findings.slice(before)) f.line = n;
          return part.slice(0, part.indexOf(trimmed[0]!)) + masked;
        } catch {
          // a log line that only starts with a brace
        }
      }
      return engine.text(part, [], n);
    })
    .join('');
}

// ---------------------------------------------------------------- formats

export function detectFormat(content: string, filename?: string): Format {
  const ext = filename?.toLowerCase().match(/\.([a-z0-9]+)$/)?.[1];
  if (ext === 'har') return 'har';
  if (ext === 'csv' || ext === 'tsv') return 'csv';
  if (ext === 'ndjson' || ext === 'jsonl') return 'ndjson';
  const trimmed = content.trimStart();
  if (ext === 'json' || trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      return isHar(JSON.parse(content)) ? 'har' : 'json';
    } catch {
      const lines = content.split(/\r?\n/).filter((l) => l.trim());
      if (lines.length > 0 && lines.every((l) => l.trim().startsWith('{'))) return 'ndjson';
    }
  }
  return 'text';
}

function indentOf(json: string): string | number | undefined {
  const m = /^\{?\[?\r?\n([ \t]+)\S/m.exec(json) ?? /\n([ \t]+)["{[\d-tfn]/.exec(json);
  if (!m) return undefined;
  return m[1]!.includes('\t') ? '\t' : m[1]!.length;
}

export function maskContentAs(engine: Engine, content: string, format: Format): string {
  switch (format) {
    case 'har':
    case 'json': {
      const parsed = JSON.parse(content) as unknown;
      let result: unknown;
      if (format === 'har') {
        result = structuredClone(parsed);
        maskHar(engine, result as Json);
      } else {
        result = engine.value(parsed, []);
      }
      return JSON.stringify(result, null, indentOf(content)) + (/\n$/.test(content) ? '\n' : '');
    }
    case 'csv':
      return maskCsv(engine, content);
    case 'ndjson':
      return maskLines(engine, content);
    default:
      return engine.text(content, [], 1);
  }
}
