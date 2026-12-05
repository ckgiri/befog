import { detectors, findMatches, isNotASecret, looksGenerated } from './detect.js';
import { kindForKey, normaliseKey, personKinds } from './keys.js';
import { createReplacer, label, normalise } from './mask.js';
import type { Entry, Finding, Options } from './types.js';

type Path = (string | number)[];

/** What happens to each sensitive value: replaced (mask), recorded (scan) or swapped for a placeholder (vault). */
export type Action = 'mask' | 'scan' | 'vault';

const INHERITED = new Set(['address', 'name', 'location', 'birthdate', 'bank', 'id', 'email', 'phone']);

const PLACEHOLDER = /^\[[A-Z0-9_]+\]$/;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object') return false;
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

export class Engine {
  readonly findings: Finding[] = [];
  readonly entries: Entry[] = [];
  private readonly list;
  private readonly replacer;
  private readonly vault = new Map<string, string>();
  private readonly counters = new Map<string, number>();

  constructor(
    private readonly options: Options,
    private readonly action: Action,
  ) {
    this.list = detectors(options);
    this.replacer = createReplacer(options.mode ?? 'redact', options.key);
  }

  /** The kind a field name implies, honouring the keys and sensitiveKeys options. */
  kindFor(name: string): string | undefined {
    return this.options.keys === false ? undefined : kindForKey(name, this.options.sensitiveKeys);
  }

  private allowed(value: string): boolean {
    return (this.options.allow ?? []).some((rule) => (typeof rule === 'string' ? rule === value : rule.test(value)));
  }

  private wanted(kind: string): boolean {
    const { only, skip } = this.options;
    return (!only || only.includes(kind)) && !(skip ?? []).includes(kind);
  }

  /** Handles one sensitive value and returns what replaces it. */
  private handle(type: string, value: string, path: Path, start: number, end: number, line?: number): string {
    if (this.allowed(value) || PLACEHOLDER.test(value)) return value;
    if (this.action === 'scan') {
      this.findings.push({ type, value, path: [...path], start, end, ...(line === undefined ? {} : { line }) });
      return value;
    }
    if (this.action === 'vault') {
      const id = `${type}\u0000${normalise(type, value)}`;
      let placeholder = this.vault.get(id);
      if (!placeholder) {
        const n = (this.counters.get(type) ?? 0) + 1;
        this.counters.set(type, n);
        placeholder = `[${label(type)}_${n}]`;
        this.vault.set(id, placeholder);
        this.entries.push({ placeholder, value, type });
      }
      return placeholder;
    }
    return this.replacer.replace(type, value);
  }

  /** Masks the sensitive parts of a string. `firstLine` numbers findings when the string is one line of a file. */
  text(text: string, path: Path = [], firstLine?: number): string {
    const matches = findMatches(text, this.list);
    if (matches.length === 0) return text;
    let out = '';
    let last = 0;
    // Line numbers are counted forward from the previous match, so long texts stay linear.
    let line = firstLine;
    let counted = 0;
    for (const m of matches) {
      if (line !== undefined) {
        for (let i = text.indexOf('\n', counted); i >= 0 && i < m.start; i = text.indexOf('\n', i + 1)) line++;
        counted = m.start;
      }
      out += text.slice(last, m.start) + this.handle(m.type, text.slice(m.start, m.end), path, m.start, m.end, line);
      last = m.end;
    }
    return out + text.slice(last);
  }

  /** Masks a value that is known to be a credential (an Authorization header), with no exceptions for word-like values. */
  credential(value: string, path: Path): string {
    return value === '' || !this.wanted('secret') ? value : this.handle('secret', value, path, 0, value.length);
  }

  /** Masks a whole value because its field name says what it is ("password", "email"...). */
  private whole(kind: string, value: string, path: Path): string {
    if (value === '' || !this.wanted(kind)) return this.text(value, path);
    // A generic field kind gives way to a more precise one when the whole value matches it
    // ("token": "eyJ..." is a JWT, "secret": "ghp_..." keeps its GitHub prefix).
    if (kind === 'secret' || kind === 'password') {
      // A value that is entirely one known format is masked as that format, before any exception below.
      const [match, extra] = findMatches(value, this.list);
      if (match && !extra && match.start === 0 && match.end === value.length) {
        return this.handle(match.type, value, path, 0, value.length);
      }
      // "token": "string" in a schema, "apiKey": "$API_KEY" in a config: descriptions, not secrets.
      if (isNotASecret(value)) return value;
      // Field names mislead ("token": "AddSearchBot" is a robots.txt name): a generated secret has digits or symbols.
      // Only for ambiguous names: a bare "token" field and cookie values ("theme=dark"); "apiKey": "abc" is still masked.
      const last = path[path.length - 1];
      const ambiguous = typeof last === 'string' && ['token', 'value'].includes(normaliseKey(last));
      if (kind === 'secret' && ambiguous && !looksGenerated(value)) return this.text(value, path);
    }
    return this.handle(kind, value, path, 0, value.length);
  }

  /** Walks any value. Objects and arrays are copied; the input is never changed. */
  value(input: unknown, path: Path = [], kind?: string, seen = new WeakMap<object, unknown>()): unknown {
    if (typeof input === 'string') return kind ? this.whole(kind, input, path) : this.text(input, path);
    if (typeof input === 'number' || typeof input === 'bigint') {
      if (!kind || !this.wanted(kind) || (typeof input === 'number' && !Number.isFinite(input))) return input;
      const masked = this.whole(kind, String(input), path);
      // Keep numbers as numbers when the replacement is still a number (fake phone, hashed PIN stays a string).
      return /^-?\d+(?:\.\d+)?$/.test(masked) ? (typeof input === 'bigint' ? BigInt(masked) : Number(masked)) : masked;
    }
    if (input === null || typeof input !== 'object') return input;
    if (seen.has(input)) return seen.get(input);

    if (Array.isArray(input)) {
      const copy: unknown[] = [];
      seen.set(input, copy);
      input.forEach((item, i) => copy.push(this.value(item, [...path, i], kind, seen)));
      return copy;
    }
    if (input instanceof Error) {
      // Errors carry personal data in their message and stack: copied with the same prototype, so instanceof still works.
      const copy = Object.create(Object.getPrototypeOf(input) as object) as Record<string, unknown>;
      seen.set(input, copy);
      for (const key of Object.getOwnPropertyNames(input)) {
        // `stack` is an accessor in recent V8 versions: read it, and store the masked text as a plain value.
        const { enumerable = false } = Object.getOwnPropertyDescriptor(input, key)!;
        const value = this.value((input as unknown as Record<string, unknown>)[key], [...path, key], undefined, seen);
        Object.defineProperty(copy, key, { value, enumerable, writable: true, configurable: true });
      }
      return copy;
    }
    if (!isPlainObject(input)) return input; // Dates, Maps, class instances, buffers: left as they are

    const copy: Record<string, unknown> = {};
    seen.set(input, copy);
    // Structured personal data passes its kind down (address: { street, city }); a secret-ish name does not
    // (a JSON Schema's "token": { "description": ..., "minLength": 1 } is not a token).
    if (kind && !INHERITED.has(kind)) kind = undefined;
    const entries = Object.entries(input);
    const kinds = personKinds(
      entries.map(([key]) => key),
      (key) => this.kindFor(key),
    );
    entries.forEach(([key, child], i) => {
      copy[key] = this.value(child, [...path, key], kinds[i] ?? kind, seen);
    });
    // Symbol keys are metadata, such as winston's Symbol.for('level'): copied as they are.
    for (const symbol of Object.getOwnPropertySymbols(input)) {
      if (Object.prototype.propertyIsEnumerable.call(input, symbol)) {
        (copy as Record<symbol, unknown>)[symbol] = (input as Record<symbol, unknown>)[symbol];
      }
    }
    return copy;
  }

  /** Puts original values back in place of the placeholders made in vault mode. */
  restore<U>(input: U, seen = new WeakMap<object, unknown>()): U {
    const byPlaceholder = new Map(this.entries.map((e) => [e.placeholder, e.value]));
    const swap = (text: string) => text.replace(/\[[A-Z0-9_]+_\d+\]/g, (p) => byPlaceholder.get(p) ?? p);
    const walk = (value: unknown): unknown => {
      if (typeof value === 'string') return swap(value);
      if (value === null || typeof value !== 'object') return value;
      if (seen.has(value)) return seen.get(value);
      if (Array.isArray(value)) {
        const copy: unknown[] = [];
        seen.set(value, copy);
        for (const item of value) copy.push(walk(item));
        return copy;
      }
      if (!isPlainObject(value)) return value;
      const copy: Record<string, unknown> = {};
      seen.set(value, copy);
      for (const [key, child] of Object.entries(value)) copy[key] = walk(child);
      return copy;
    };
    return walk(input) as U;
  }
}
