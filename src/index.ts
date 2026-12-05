import { Engine } from './engine.js';
import { detectFormat, isHar, maskContentAs, maskCsv, maskHar, maskLines } from './formats.js';
import type { Finding, Format, Masked, Options } from './types.js';

export type { Entry, Finding, Format, Kind, Masked, Mode, Options, Pattern } from './types.js';
export { detectFormat } from './formats.js';
export { kindForKey } from './keys.js';
export { isCard, isIban, isJwt, isPhone, luhn } from './detect.js';

/**
 * Hides personal data and secrets in a string, object or array. Returns a masked copy of the same shape;
 * the input is never changed.
 *
 * ```js
 * befog('Call jane@acme.com')                  // 'Call [EMAIL]'
 * befog({ user: 'jane', password: 'hunter2' }) // { user: 'jane', password: '[PASSWORD]' }
 * befog(text, { mode: 'fake', key })           // realistic fakes, the same for the same input
 * ```
 */
export function befog<T>(input: T, options: Options = {}): T {
  return new Engine(options, 'mask').value(input) as T;
}

/** Lists the personal data and secrets in a value, without changing anything. */
export function scan(input: unknown, options: Options = {}): Finding[] {
  const engine = new Engine(options, 'scan');
  if (typeof input === 'string') engine.text(input, [], 1);
  else engine.value(input);
  return engine.findings;
}

/**
 * Reversible masking, for sending data to an AI model or another service:
 * personal data becomes placeholders such as `[EMAIL_1]`, and `restore` puts it back in the answer.
 *
 * ```js
 * const { value, restore } = mask('Email jane@acme.com about the refund');
 * const answer = await llm(value);  // the model only sees [EMAIL_1]
 * restore(answer);                  // real address back in the reply
 * ```
 */
export function mask<T>(input: T, options: Options = {}): Masked<T> {
  const engine = new Engine(options, 'vault');
  const value = (typeof input === 'string' ? engine.text(input) : engine.value(input)) as T;
  return { value, restore: (later) => engine.restore(later), entries: engine.entries };
}

/**
 * Cleans a HAR (HTTP Archive) file: auth headers, cookies, tokens in URLs and form fields,
 * and personal data in request and response bodies. Accepts and returns either the JSON text or the parsed object.
 */
export function befogHar<T extends string | object>(har: T, options: Options = {}): T {
  const engine = new Engine(options, 'mask');
  const parsed: unknown = typeof har === 'string' ? JSON.parse(har) : structuredClone(har);
  if (!isHar(parsed)) throw new TypeError('Not a HAR file: expected an object with log.entries.');
  maskHar(engine, parsed as Record<string, unknown>);
  return (typeof har === 'string' ? JSON.stringify(parsed, null, har.includes('\n') ? 2 : undefined) : parsed) as T;
}

/** Cleans CSV text. Columns are judged by their header ("email", "phone"...) and every cell is scanned. */
export function befogCsv(csv: string, options: Options = {}): string {
  return maskCsv(new Engine(options, 'mask'), csv);
}

/** Cleans logs or NDJSON line by line: JSON lines are masked as objects, other lines as text. */
export function befogLines(text: string, options: Options = {}): string {
  return maskLines(new Engine(options, 'mask'), text);
}

export interface ContentOptions extends Options {
  /** Format of the content. Detected from `filename` and the content when not given. */
  format?: Format;
  /** File name, used to detect the format. */
  filename?: string;
}

/** Cleans file content of any supported format (text, JSON, NDJSON, CSV, HAR). */
export function befogContent(content: string, options: ContentOptions = {}): { output: string; format: Format } {
  const format = options.format ?? detectFormat(content, options.filename);
  return { output: maskContentAs(new Engine(options, 'mask'), content, format), format };
}

/** Scans file content of any supported format and reports what it contains, with line numbers where possible. */
export function scanContent(content: string, options: ContentOptions = {}): { findings: Finding[]; format: Format } {
  const format = options.format ?? detectFormat(content, options.filename);
  const engine = new Engine(options, 'scan');
  maskContentAs(engine, content, format);
  return { findings: engine.findings, format };
}

/**
 * Binds options once, for example a shared `key` so fakes and hashes match across calls,
 * or a logger hook: `pino({ formatters: { log: (obj) => fog.befog(obj) } })`.
 */
export function createBefog(defaults: Options = {}) {
  const merge = (options: Options = {}): Options => ({ ...defaults, ...options });
  return {
    befog: <T>(input: T, options?: Options) => befog(input, merge(options)),
    scan: (input: unknown, options?: Options) => scan(input, merge(options)),
    mask: <T>(input: T, options?: Options) => mask(input, merge(options)),
    har: <T extends string | object>(har: T, options?: Options) => befogHar(har, merge(options)),
    csv: (csv: string, options?: Options) => befogCsv(csv, merge(options)),
    lines: (text: string, options?: Options) => befogLines(text, merge(options)),
    content: (content: string, options?: ContentOptions) => befogContent(content, { ...defaults, ...options }),
  };
}

befog.scan = scan;
befog.mask = mask;
befog.har = befogHar;
befog.csv = befogCsv;
befog.lines = befogLines;
befog.content = befogContent;

export default befog;
