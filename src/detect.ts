import type { Pattern } from './types.js';

/** A detected span inside a string. */
export interface Match {
  type: string;
  start: number;
  end: number;
}

interface Detector {
  /** Kind used for only/skip filtering. */
  kind: string;
  /** Cheap test that must pass before the (slower) regular expressions run. */
  needs?: (text: string) => boolean;
  find: (text: string) => Match[];
}

const withIndices = new WeakMap<RegExp, RegExp>();

/** Runs a global regex and returns the full match, or one capture group, as matches. */
function spans(
  text: string,
  regex: RegExp,
  type: string,
  group = 0,
  validate?: (value: string, text: string, start: number) => boolean,
): Match[] {
  let re = withIndices.get(regex);
  if (!re) {
    re = new RegExp(regex.source, regex.flags.includes('d') ? regex.flags : regex.flags + 'd');
    withIndices.set(regex, re);
  }
  const out: Match[] = [];
  for (const m of text.matchAll(re)) {
    const value = m[group];
    const range = m.indices?.[group];
    if (!value || !range) continue;
    if (validate && !validate(value, text, range[0])) continue;
    out.push({ type, start: range[0], end: range[1] });
  }
  return out;
}

// ---------------------------------------------------------------- validators

export function luhn(digits: string): boolean {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

/** Card number prefixes (IIN ranges) of the major networks. */
function cardPrefix(digits: string): boolean {
  const two = Number(digits.slice(0, 2));
  const four = Number(digits.slice(0, 4));
  return (
    digits[0] === '4' || // Visa
    (two >= 51 && two <= 55) || // Mastercard
    (four >= 2221 && four <= 2720) || // Mastercard 2-series
    two === 34 ||
    two === 37 || // Amex
    digits.startsWith('6011') ||
    two === 65 ||
    (Number(digits.slice(0, 3)) >= 644 && Number(digits.slice(0, 3)) <= 649) || // Discover
    two === 35 || // JCB
    two === 36 ||
    two === 38 ||
    (Number(digits.slice(0, 3)) >= 300 && Number(digits.slice(0, 3)) <= 305) || // Diners
    two === 62 || // UnionPay
    two === 50 ||
    (two >= 56 && two <= 69) // Maestro
  );
}

export function isCard(value: string): boolean {
  const digits = value.replace(/[ -]/g, '');
  if (!/^\d{13,19}$/.test(digits)) return false;
  // Separators must be used consistently ("4242 4242 4242 4242", not "4242-42 424242").
  const separators = new Set(value.replace(/\d/g, ''));
  if (separators.size > 1) return false;
  return cardPrefix(digits) && luhn(digits);
}

export function isIban(value: string): boolean {
  const iban = value.replace(/ /g, '').toUpperCase();
  if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(iban)) return false;
  const rearranged = iban.slice(4) + iban.slice(0, 4);
  let remainder = 0;
  for (const ch of rearranged) {
    const code = ch.charCodeAt(0);
    const part = code >= 65 ? String(code - 55) : ch;
    for (const digit of part) remainder = (remainder * 10 + Number(digit)) % 97;
  }
  return remainder === 1;
}

function decodeBase64Url(part: string): string | undefined {
  try {
    const base64 = part.replace(/-/g, '+').replace(/_/g, '/');
    const bytes = Uint8Array.from(atob(base64 + '='.repeat((4 - (base64.length % 4)) % 4)), (c) => c.charCodeAt(0));
    return new TextDecoder().decode(bytes);
  } catch {
    return undefined;
  }
}

export function isJwt(value: string): boolean {
  const header = decodeBase64Url(value.split('.')[0] ?? '');
  if (!header) return false;
  try {
    const parsed = JSON.parse(header) as Record<string, unknown>;
    return typeof parsed === 'object' && parsed !== null && ('alg' in parsed || 'typ' in parsed);
  } catch {
    return false;
  }
}

function ipv4Octets(value: string): number[] {
  return value.split('.').map(Number);
}

export function isPrivateIpv4(value: string): boolean {
  const [a, b] = ipv4Octets(value) as [number, number];
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
}

/** Addresses that never identify anyone: loopback, "any", broadcast and the documentation ranges befog uses for fakes. */
function isBoringIpv4(value: string): boolean {
  const [a, b, c] = ipv4Octets(value) as [number, number, number];
  return (
    a === 127 ||
    value === '0.0.0.0' ||
    value === '255.255.255.255' ||
    (a === 192 && b === 0 && c === 2) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113)
  );
}

export function isIpv6(value: string): boolean {
  if (!value.includes(':')) return false;
  const doubles = value.split('::').length - 1;
  if (doubles > 1) return false;
  let groups = value.split(':');
  if (doubles === 1) {
    const [head, tail] = value.split('::') as [string, string];
    groups = [...(head ? head.split(':') : []), ...(tail ? tail.split(':') : [])];
    if (groups.length > 7) return false;
  } else if (groups.length !== 8) {
    return false;
  }
  return groups.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g));
}

function isBoringIpv6(value: string): boolean {
  const lower = value.toLowerCase();
  return lower === '::1' || lower === '::' || lower.startsWith('2001:db8:') || lower.startsWith('fe80:');
}

/** Phone numbers: 8 to 15 digits with "+", or 10 to 11 digits in a usual written format. */
export function isPhone(value: string): boolean {
  const digits = value.replace(/\D/g, '');
  const international = value.startsWith('+');
  if (international ? digits.length < 8 || digits.length > 15 : digits.length < 10 || digits.length > 11) return false;
  if ((value.match(/\(/g) ?? []).length !== (value.match(/\)/g) ?? []).length) return false;
  // Dates, times, IP addresses and version numbers look like digit groups too.
  if (/^\d{4}[-./]\d{1,2}[-./]\d{1,2}/.test(value) || /^\d{1,2}[-./]\d{1,2}[-./]\d{2,4}$/.test(value)) return false;
  const groups = value.split(/[\s().-]+/).filter(Boolean);
  if (!international) {
    if (groups.length < 2) return false; // a bare run of digits is more often an ID than a phone number
    const separators = new Set(value.replace(/[\d+]/g, ''));
    if (separators.size === 1 && separators.has('.') && groups.length !== 3) return false;
  }
  // National numbers with a trunk 0 are often written in two groups: 07911 123456, 0612 345678.
  const trunk = !international && groups.length === 2 && value.startsWith('0');
  return groups.every((g) => g.replace('+', '').length <= (trunk ? 6 : 5));
}

export function isSsn(value: string): boolean {
  const [area, group, serial] = value.split('-') as [string, string, string];
  return area !== '000' && area !== '666' && area[0] !== '9' && group !== '00' && serial !== '0000';
}

/** Reserved for documentation and tests (RFC 2606, RFC 6761): never a real person's address. */
export function isReservedEmail(value: string): boolean {
  const domain = value.slice(value.lastIndexOf('@') + 1).toLowerCase();
  return (
    /^example\.(?:com|org|net)$/.test(domain) ||
    /(?:^|\.)(?:example|test|invalid|localhost)$/.test(domain) ||
    domain === 'localhost'
  );
}

/** North American 555-0100 to 555-0199 are reserved for fiction and examples. */
export function isFictionalPhone(value: string): boolean {
  return /55501\d\d$/.test(value.replace(/\D/g, ''));
}

/**
 * Whether a value under an ambiguous name ("token", a cookie) looks machine-generated:
 * long, digit-heavy or containing symbols. "Channel3Bot" and "dark" do not; "abc123" and hex tokens do.
 */
export function looksGenerated(value: string): boolean {
  const digits = (value.match(/\d/g) ?? []).length;
  // Long names ("MyCentralAIScraperBot") are common; long random tokens almost always contain digits.
  return (value.length >= 20 && digits >= 2) || digits / value.length >= 0.25 || /[^A-Za-z0-9\-_. ]/.test(value);
}

/** Field values that are types, keywords or references to a secret kept elsewhere. */
export function isNotASecret(value: string): boolean {
  return (
    NOT_A_SECRET.test(value) ||
    REFERENCE.test(value) ||
    CODE.test(value) ||
    (PROPERTY_PATH.test(value) && !looksGenerated(value))
  );
}

// ---------------------------------------------------------------- detectors

/** Words that, before "=" or ":", mean the value after them is a secret. */
const ASSIGNMENT =
  /(?<![A-Za-z0-9])(pass(?:word|wd|phrase)?|pwd|secret|client[_-]?secret|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|private[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|id[_-]?token|token|session[_-]?id|sessionid|auth)(?![A-Za-z0-9])(["']?[ \t]*[:=][ \t]*["']?)([^\s"',;&<>}{)]{3,})/gi;

/** Values after "token:" and friends that are types, keywords or settings, not secrets (`token: string`, `id-token: write`). */
const NOT_A_SECRET =
  /^(?:true|false|null|nil|undefined|none|empty|await|new|function|async|require|import|this|typeof|yield|return|const|let|var|string|str|number|int|integer|boolean|bool|any|unknown|object|void|never|bytes|text|varchar|uuid|write|read|required|optional|hidden|redacted|secret|token|password|changeme|example|placeholder|xxx+|\*+|\.+|\[[A-Z0-9_]+\])$/i;

/** References to a secret kept elsewhere, not the secret itself: `${{ secrets.X }}`, `$TOKEN`, `process.env.X`, `<token>`. */
const REFERENCE = /^(?:\$[{(A-Za-z_]|%|\{|<|process\.env\b|env\.|secrets\.|os\.environ|getenv)/i;

/** Code, not a value: a call, a regex or array literal, or a property path (`token = new Map()`, `key = req.headers.x`). */
const CODE = /\(|^[/[]/;
/** A property path such as config.auth.token: code, unless it looks generated. */
const PROPERTY_PATH = /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$/;

/** Inside an SVG attribute such as d="M8 0C3.58 0 ...", where decimal runs look like IP addresses. */
function inSvgAttribute(text: string, start: number): boolean {
  const before = text.slice(Math.max(0, start - 2000), start);
  // d="M8 0C3.58...", d: 'M...', or any string that starts with an SVG "move to" command: P('M12 2.8 4.5...')
  return (
    /\b(?:d|points|viewBox|transform|path)\s*[=:]\s*["'`][^"'`]*$/.test(before) ||
    /["'`][Mm]\s?-?\d[^"'`]*$/.test(before)
  );
}

/** Known secret formats, each with the literal prefixes that must appear before its pattern is worth running. */
const KNOWN_SECRETS: [string[], RegExp][] = [
  [['AKIA', 'ASIA'], /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g], // AWS access key id
  [['ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_'], /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b/g], // GitHub tokens
  [['github_pat_'], /\bgithub_pat_[A-Za-z0-9_]{50,}\b/g],
  [['glpat-'], /\bglpat-[A-Za-z0-9_-]{20,}\b/g], // GitLab
  [['xox'], /\bxox[abposr]-[A-Za-z0-9-]{10,}\b/g], // Slack
  [['_live_', '_test_'], /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g], // Stripe secret and restricted keys
  [['whsec_'], /\bwhsec_[A-Za-z0-9]{24,}\b/g], // Stripe webhook secret
  [['sk-'], /\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b/g], // OpenAI, Anthropic and similar
  [['AIza'], /\bAIza[0-9A-Za-z_-]{35}\b/g], // Google API key
  [['npm_'], /\bnpm_[A-Za-z0-9]{36}\b/g], // npm
  [['SG.'], /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g], // SendGrid
  [['hf_'], /\bhf_[A-Za-z0-9]{30,}\b/g], // Hugging Face
  [['dop_v1_'], /\bdop_v1_[a-f0-9]{64}\b/g], // DigitalOcean
  [['shp'], /\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b/g], // Shopify
];

const LOCAL_CHAR = /[A-Za-z0-9._%+-]/;
const DOMAIN = /(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,24}\b/y;

/** Finds emails by starting from each "@", instead of trying a regex at every position. */
function findEmails(text: string): Match[] {
  const out: Match[] = [];
  let at = text.indexOf('@');
  while (at >= 0) {
    let start = at;
    while (start > 0 && at - start < 64 && LOCAL_CHAR.test(text[start - 1]!)) start--;
    DOMAIN.lastIndex = at + 1;
    const domain = start < at && (start === 0 || !LOCAL_CHAR.test(text[start - 1]!)) ? DOMAIN.exec(text) : null;
    if (domain) {
      const end = at + 1 + domain[0].length;
      if (!isReservedEmail(text.slice(start, end))) out.push({ type: 'email', start, end });
      at = text.indexOf('@', end);
    } else {
      at = text.indexOf('@', at + 1);
    }
  }
  return out;
}

function builtIn(privateIps: boolean): Detector[] {
  return [
    {
      kind: 'private-key',
      needs: (t) => t.includes('PRIVATE KEY'),
      find: (t) =>
        spans(t, /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, 'private-key'),
    },
    {
      kind: 'jwt',
      needs: (t) => t.includes('eyJ'),
      find: (t) => spans(t, /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, 'jwt', 0, isJwt),
    },
    {
      kind: 'password',
      // scheme://user:password@host
      needs: (t) => t.includes('://') && t.includes('@'),
      find: (t) => spans(t, /\b[a-z][a-z0-9+.-]*:\/\/[^\s:@/]+:([^\s@/]+)@/gi, 'password', 1),
    },
    {
      kind: 'secret',
      find: (t) => [
        ...KNOWN_SECRETS.flatMap(([prefixes, regex]) =>
          prefixes.some((p) => t.includes(p)) ? spans(t, regex, 'secret') : [],
        ),
        ...(t.includes('Bearer') ? spans(t, /\bBearer\s+([A-Za-z0-9._~+/-]{8,}=*)/g, 'secret', 1) : []),
        ...(t.includes('Basic') ? spans(t, /\bBasic\s+([A-Za-z0-9+/]{8,}=*)/g, 'secret', 1) : []),
      ],
    },
    {
      kind: 'secret',
      find: (t) => {
        const out: Match[] = [];
        for (const m of t.matchAll(ASSIGNMENT)) {
          const value = m[3]!;
          if (isNotASecret(value)) continue;
          const password = /^p(?:ass|wd)/i.test(m[1]!);
          // "token": "Channel3Bot", "secret: just a contact": names and words, not generated secrets.
          // Passwords can be plain words, so they are always masked.
          if (!password && !looksGenerated(value)) continue;
          const start = m.index + m[1]!.length + m[2]!.length;
          out.push({ type: password ? 'password' : 'secret', start, end: start + value.length });
        }
        return out;
      },
    },
    {
      kind: 'email',
      needs: (t) => t.includes('@'),
      find: findEmails,
    },
    {
      // Before cards: the digits at the end of an IBAN can pass the Luhn check.
      kind: 'iban',
      find: (t) => spans(t, /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}\b/g, 'iban', 0, isIban),
    },
    {
      kind: 'card',
      find: (t) =>
        spans(
          t,
          /(?<![A-Za-z0-9-])\d(?:[ -]?\d){12,18}(?![A-Za-z0-9-])/g,
          'card',
          0,
          (v, s, i) => isCard(v) && !inSvgAttribute(s, i),
        ),
    },
    {
      kind: 'ssn',
      find: (t) => spans(t, /(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])/g, 'ssn', 0, isSsn),
    },
    {
      kind: 'ip',
      find: (t) => [
        ...spans(
          t,
          /(?<![\d.]|\bv|[A-Za-z]\/)(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.]*\d|\/\d)/g,
          'ip',
          0,
          (v, t, start) =>
            !isBoringIpv4(v) &&
            (privateIps || !isPrivateIpv4(v)) &&
            !/\b(?:version|ver|v|release|build)\s*$/i.test(t.slice(Math.max(0, start - 12), start)) &&
            !inSvgAttribute(t, start),
        ),
        ...spans(
          t,
          /(?<![\w:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:]|\/\d)/g,
          'ip',
          0,
          (v) => isIpv6(v) && !isBoringIpv6(v),
        ),
      ],
    },
    {
      kind: 'phone',
      find: (t) =>
        spans(
          t,
          /(?<![\w+.-])(?:\+\d[\d\s().-]{6,20}\d|\(?\d{2,5}\)?[\s.-]\d[\d\s.-]{4,14}\d)(?![\w-])/g,
          'phone',
          0,
          (v, s, i) => isPhone(v) && !isFictionalPhone(v) && !inSvgAttribute(s, i),
        ),
    },
  ];
}

function custom(pattern: Pattern): Detector {
  const flags = pattern.pattern.flags.includes('g') ? pattern.pattern.flags : pattern.pattern.flags + 'g';
  const regex = new RegExp(pattern.pattern.source, flags.replace('y', ''));
  return { kind: pattern.type, find: (t) => spans(t, regex, pattern.type, 0, pattern.validate) };
}

export interface DetectOptions {
  only?: string[] | undefined;
  skip?: string[] | undefined;
  patterns?: Pattern[] | undefined;
  privateIps?: boolean | undefined;
}

/** Builds the detector list once per befog instance. */
export function detectors(options: DetectOptions): Detector[] {
  const all = [...(options.patterns ?? []).map(custom), ...builtIn(options.privateIps !== false)];
  return all.filter((d) => (!options.only || options.only.includes(d.kind)) && !(options.skip ?? []).includes(d.kind));
}

/**
 * Finds every sensitive span in a string. Earlier detectors win when spans overlap,
 * so a JWT is not also reported as a secret, and a card number not as a phone number.
 */
export function findMatches(text: string, list: Detector[]): Match[] {
  if (text.length < 3) return [];
  // Earlier detectors win overlaps. `taken` stays sorted and free of overlaps; each detector's matches are
  // sorted and merged into it in one linear pass, so large texts with many findings stay fast.
  let taken: Match[] = [];
  for (const detector of list) {
    if (detector.needs && !detector.needs(text)) continue;
    const found = detector.find(text).sort((a, b) => a.start - b.start || b.end - a.end);
    if (found.length === 0) continue;
    const merged: Match[] = [];
    let i = 0;
    let lastEnd = -1; // end of the last match accepted from this detector
    for (const match of found) {
      while (i < taken.length && taken[i]!.end <= match.start) merged.push(taken[i++]!);
      const next = taken[i];
      if (match.start < lastEnd || (next && next.start < match.end)) continue;
      merged.push(match);
      lastEnd = match.end;
    }
    while (i < taken.length) merged.push(taken[i++]!);
    taken = merged;
  }
  return taken;
}
