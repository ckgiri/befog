import { luhn } from './detect.js';
import { hmacSha256, randomKey, toHex } from './sha256.js';
import type { Mode } from './types.js';

const FIRST = [
  'Alex',
  'Avery',
  'Bailey',
  'Blake',
  'Cameron',
  'Casey',
  'Charlie',
  'Dakota',
  'Drew',
  'Eden',
  'Elliot',
  'Emery',
  'Finley',
  'Frankie',
  'Harper',
  'Hayden',
  'Jamie',
  'Jordan',
  'Jules',
  'Kai',
  'Kendall',
  'Logan',
  'Morgan',
  'Noel',
  'Parker',
  'Quinn',
  'Reese',
  'Riley',
  'Robin',
  'Rowan',
  'Sage',
  'Sam',
  'Skyler',
  'Taylor',
  'Toni',
  'Wren',
];
const LAST = [
  'Abbott',
  'Baker',
  'Bennett',
  'Brooks',
  'Carter',
  'Collins',
  'Cooper',
  'Dalton',
  'Ellis',
  'Fisher',
  'Foster',
  'Garcia',
  'Grant',
  'Hayes',
  'Hughes',
  'Jensen',
  'Kim',
  'Lane',
  'Lopez',
  'Mason',
  'Meyer',
  'Morgan',
  'Nguyen',
  'Novak',
  'Owens',
  'Patel',
  'Quinn',
  'Reed',
  'Rivera',
  'Rossi',
  'Sato',
  'Shaw',
  'Silva',
  'Turner',
  'Walsh',
  'Young',
];
const STREETS = ['Maple', 'Oak', 'Cedar', 'Elm', 'Pine', 'Lake', 'Hill', 'Park', 'River', 'Mill', 'Church', 'Station'];
const STREET_TYPES = ['Street', 'Avenue', 'Road', 'Lane', 'Drive', 'Way', 'Court', 'Place'];
const DOMAINS = ['example.com', 'example.org', 'example.net'];

/** Known secret prefixes kept by `partial` and `fake`, so the kind of key stays visible. */
const SECRET_PREFIX =
  /^(?:sk-ant-|sk-proj-|sk-|sk_live_|sk_test_|rk_live_|rk_test_|whsec_|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|glpat-|xox[abposr]-|AKIA|ASIA|AIza|npm_|hf_|SG\.|dop_v1_|shp(?:at|ca|pa|ss)_)/;

/** Deterministic random numbers derived from a key and a value. */
class Rand {
  private bytes: Uint8Array;
  private index = 0;
  private round = 0;

  constructor(
    private readonly key: Uint8Array | string,
    private readonly seed: string,
  ) {
    this.bytes = hmacSha256(key, seed);
  }

  /** An integer from 0 to max - 1. */
  int(max: number): number {
    if (this.index + 4 > this.bytes.length) {
      this.round++;
      this.bytes = hmacSha256(this.key, `${this.seed}\u0000${this.round}`);
      this.index = 0;
    }
    const b = this.bytes;
    const n =
      ((b[this.index]! << 24) | (b[this.index + 1]! << 16) | (b[this.index + 2]! << 8) | b[this.index + 3]!) >>> 0;
    this.index += 4;
    return n % max;
  }

  pick<T>(list: readonly T[]): T {
    return list[this.int(list.length)]!;
  }

  digit(nonZero = false): string {
    return String(nonZero ? 1 + this.int(9) : this.int(10));
  }

  letter(): string {
    return String.fromCharCode(65 + this.int(26));
  }
}

const LOWER = 'abcdefghijklmnopqrstuvwxyz';
const UPPER = LOWER.toUpperCase();

/** Same shape, random content: digits stay digits, letters stay letters (and keep their case), the rest is kept. */
function shape(value: string, rand: Rand): string {
  let out = '';
  for (const ch of value) {
    if (ch >= '0' && ch <= '9') out += rand.digit();
    else if (ch >= 'a' && ch <= 'z') out += LOWER[rand.int(26)];
    else if (ch >= 'A' && ch <= 'Z') out += UPPER[rand.int(26)];
    else out += ch;
  }
  return out;
}

/** Puts new digits into the digit positions of a formatted value ("(415) 555-0100"). */
function refill(format: string, digits: string): string {
  let i = 0;
  return format.replace(/\d/g, () => digits[i++] ?? '0');
}

function label(type: string): string {
  return type.toUpperCase().replace(/[^A-Z0-9]+/g, '_');
}

/** Value used for consistency, so "Jane@Acme.com" and "jane@acme.com" get the same replacement. */
export function normalise(type: string, value: string): string {
  switch (type) {
    case 'email':
      return value.trim().toLowerCase();
    case 'phone':
    case 'card':
    case 'ssn':
      return value.replace(/\D/g, '');
    case 'iban':
      return value.replace(/\s/g, '').toUpperCase();
    default:
      return value.trim();
  }
}

// ---------------------------------------------------------------- partial

function keepLast(value: string, keep: number): string {
  const total = (value.match(/\d/g) ?? []).length;
  let seen = 0;
  return value.replace(/\d/g, (d) => (++seen > total - keep ? d : '*'));
}

function partial(type: string, value: string): string {
  switch (type) {
    case 'email': {
      const at = value.lastIndexOf('@');
      return `${value[0]}***${value.slice(at)}`;
    }
    case 'phone':
      return keepLast(value, Math.min(4, Math.floor(value.replace(/\D/g, '').length / 3)));
    case 'card':
    case 'bank':
      return keepLast(value, 4);
    case 'ssn':
      return keepLast(value, 4);
    case 'iban': {
      const total = (value.match(/[A-Z0-9]/gi) ?? []).length;
      let seen = 0;
      return value.replace(/[A-Z0-9]/gi, (c) => (++seen <= 2 || seen > total - 4 ? c : '*'));
    }
    case 'ip':
      return value.includes(':')
        ? value.split(':').slice(0, 2).join(':') + ':****'
        : value.split('.').slice(0, 2).join('.') + '.*.*';
    case 'secret':
    case 'private-key': {
      const prefix = SECRET_PREFIX.exec(value)?.[0];
      return prefix ? `${prefix}****` : `[${label(type)}]`;
    }
    case 'password':
    case 'jwt':
      return `[${label(type)}]`;
    default:
      return value.length <= 2 ? '**' : `${value[0]}***`;
  }
}

// ---------------------------------------------------------------- fake

function fakeCard(value: string, rand: Rand): string {
  const length = value.replace(/\D/g, '').length;
  let digits = length === 15 ? '378282' : '400000'; // test-card ranges: never a real customer's card
  while (digits.length < length - 1) digits += rand.digit();
  for (let check = 0; check <= 9; check++) {
    if (luhn(digits + check)) {
      digits += check;
      break;
    }
  }
  return refill(value, digits);
}

function fakeIban(value: string, rand: Rand): string {
  const compact = value.replace(/\s/g, '').toUpperCase();
  const country = compact.slice(0, 2);
  // Same shape as the original (GB IBANs keep four bank letters), with valid check digits.
  let bban = '';
  for (const ch of compact.slice(4)) bban += ch >= 'A' && ch <= 'Z' ? rand.letter() : rand.digit();
  let remainder = 0;
  for (const ch of bban + country + '00') {
    const part = ch >= 'A' ? String(ch.charCodeAt(0) - 55) : ch;
    for (const digit of part) remainder = (remainder * 10 + Number(digit)) % 97;
  }
  const iban = country + String(98 - remainder).padStart(2, '0') + bban;
  return value.includes(' ') ? iban.replace(/(.{4})(?=.)/g, '$1 ') : iban;
}

function fakePhone(value: string, rand: Rand): string {
  const digits = value.replace(/\D/g, '');
  const international = value.trimStart().startsWith('+');
  const nanp = international
    ? digits.startsWith('1') && digits.length === 11
    : digits.length === 10 || (digits.length === 11 && digits[0] === '1');
  if (nanp) {
    // North American fictional numbers: 555-01XX is reserved for films and examples.
    const country = digits.length === 11 ? '1' : '';
    const area = `${2 + rand.int(8)}${rand.digit()}${rand.digit()}`;
    return refill(value, `${country}${area}55501${rand.digit()}${rand.digit()}`);
  }
  // Keep the country code (up to the first separator after "+") or a national leading 0.
  const country = international
    ? (/^\+?(\d{1,3})(?=\D)/.exec(value.trim())?.[1] ?? digits[0]!)
    : digits.startsWith('0')
      ? '0'
      : '';
  let out = country;
  while (out.length < digits.length) out += out.length === country.length ? rand.digit(true) : rand.digit();
  return refill(value, out);
}

function fakeIp(value: string, rand: Rand): string {
  if (value.includes(':')) {
    const hex = () => rand.int(0x10000).toString(16);
    return `2001:db8:${hex()}:${hex()}::${hex()}`;
  }
  return `${rand.pick(['192.0.2', '198.51.100', '203.0.113'])}.${1 + rand.int(254)}`;
}

function fakeDate(value: string, rand: Rand): string {
  const year = String(1950 + rand.int(55));
  const month = String(1 + rand.int(12)).padStart(2, '0');
  const day = String(1 + rand.int(12)).padStart(2, '0'); // up to 12, valid as DD/MM and MM/DD
  let m = /^(\d{4})([-/.])\d{1,2}\2\d{1,2}(.*)$/.exec(value);
  if (m) return `${year}${m[2]}${month}${m[2]}${day}${m[3]}`;
  m = /^\d{1,2}([-/.])\d{1,2}\1(\d{2}|\d{4})$/.exec(value);
  if (m) return `${day}${m[1]}${month}${m[1]}${m[2]!.length === 2 ? year.slice(2) : year}`;
  return shape(value, rand);
}

function base64Url(text: string): string {
  return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fake(type: string, value: string, rand: Rand): string {
  switch (type) {
    case 'email':
      return `${rand.pick(FIRST)}.${rand.pick(LAST)}${rand.int(100)}@${rand.pick(DOMAINS)}`.toLowerCase();
    case 'phone':
      return fakePhone(value, rand);
    case 'card':
      return fakeCard(value, rand);
    case 'iban':
      return fakeIban(value, rand);
    case 'ssn':
      return `9${rand.digit()}${rand.digit()}-${rand.digit(true)}${rand.digit()}-${rand.digit(true)}${rand.digit()}${rand.digit()}${rand.digit()}`;
    case 'ip':
      return fakeIp(value, rand);
    case 'name':
      return value.trim().includes(' ') ? `${rand.pick(FIRST)} ${rand.pick(LAST)}` : rand.pick(FIRST);
    case 'username':
      return `user${1000 + rand.int(9000)}`;
    case 'address':
      return value.length <= 10 || !/\s/.test(value)
        ? shape(value, rand)
        : `${1 + rand.int(9999)} ${rand.pick(STREETS)} ${rand.pick(STREET_TYPES)}`;
    case 'birthdate':
      return fakeDate(value, rand);
    case 'location': {
      const decimals = value.split('.')[1]?.length ?? 0;
      return ((rand.int(17800) - 8900) / 100).toFixed(Math.max(decimals, 2));
    }
    case 'jwt':
      return `${base64Url('{"alg":"HS256","typ":"JWT"}')}.${base64Url(`{"sub":"user${rand.int(100000)}"}`)}.${shape(value.split('.')[2] ?? 'signature', rand)}`;
    case 'secret':
    case 'private-key': {
      const prefix = SECRET_PREFIX.exec(value)?.[0] ?? '';
      if (type === 'private-key') {
        return value.replace(
          /(-----BEGIN [A-Z ]*-----)([\s\S]*?)(-----END [A-Z ]*-----)/,
          (_, a, body: string, b) => a + shape(body, rand) + b,
        );
      }
      return prefix + shape(value.slice(prefix.length), rand);
    }
    default:
      return shape(value, rand);
  }
}

// ---------------------------------------------------------------- replacer

export interface Replacer {
  replace: (type: string, value: string) => string;
}

/** Used when no key is given: outputs stay consistent within one process, and differ between runs. */
const PROCESS_KEY = randomKey();

export function createReplacer(mode: Mode, key: string | undefined): Replacer {
  const secret = key ?? PROCESS_KEY;
  // Logs repeat the same values constantly; replacements are deterministic, so remember recent ones.
  const cache = new Map<string, string>();
  const compute = (type: string, value: string): string => {
    switch (mode) {
      case 'partial':
        return partial(type, value);
      case 'hash':
        return `${type.toLowerCase().replace(/[^a-z0-9]+/g, '_')}_${toHex(hmacSha256(secret, `${type}\u0000${normalise(type, value)}`)).slice(0, 10)}`;
      case 'fake':
        return fake(type, value, new Rand(secret, `${type}\u0000${normalise(type, value)}`));
      default:
        return `[${label(type)}]`;
    }
  };
  return {
    replace(type, value) {
      if (mode === 'redact') return `[${label(type)}]`;
      const id = `${type}\u0000${value}`;
      let out = cache.get(id);
      if (out === undefined) {
        out = compute(type, value);
        if (cache.size >= 10_000) cache.clear();
        cache.set(id, out);
      }
      return out;
    },
  };
}

export { label };
