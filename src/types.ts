/** Kinds of personal or secret data befog knows about. Custom patterns can add their own names. */
export type Kind =
  | 'email'
  | 'phone'
  | 'card'
  | 'iban'
  | 'ssn'
  | 'ip'
  | 'jwt'
  | 'secret'
  | 'password'
  | 'private-key'
  | 'name'
  | 'username'
  | 'address'
  | 'birthdate'
  | 'id'
  | 'bank'
  | 'location';

/**
 * How found values are replaced.
 * - `redact`: a label such as `[EMAIL]` (default)
 * - `partial`: keeps a hint, such as `j***@acme.com` or `**** **** **** 4242`
 * - `hash`: a stable token such as `email_7f3a9c21d4`; the same value always gives the same token
 * - `fake`: a realistic fake value in the same format, the same for the same input
 */
export type Mode = 'redact' | 'partial' | 'hash' | 'fake';

export interface Pattern {
  /** Name used in labels and reports, e.g. `employee-id` becomes `[EMPLOYEE_ID]`. */
  type: string;
  /** Must be a global regular expression (`/.../g`); befog adds the flag if it is missing. */
  pattern: RegExp;
  /** Return false to ignore a match. */
  validate?: (match: string) => boolean;
}

export interface Options {
  /** How to replace what is found. Default `redact`. */
  mode?: Mode;
  /**
   * Secret used by `hash` and `fake`, so the same input gives the same output across runs.
   * Without it, a random key is made when befog loads, so outputs only stay consistent within one process.
   */
  key?: string;
  /** Only look for these kinds. */
  only?: string[];
  /** Never look for these kinds. */
  skip?: string[];
  /** Mask values by their field name (`password`, `email`, `x-api-key`...). Default true. */
  keys?: boolean;
  /** Extra field names to treat as sensitive, mapped to a kind (or `true` for `secret`). */
  sensitiveKeys?: Record<string, string | true>;
  /** Values that are never masked: exact strings or regular expressions. */
  allow?: (string | RegExp)[];
  /** Extra patterns to detect. */
  patterns?: Pattern[];
  /** Also mask private network addresses such as 10.0.0.1 and 192.168.1.1. Default true. */
  privateIps?: boolean;
}

/** One thing befog found. */
export interface Finding {
  type: string;
  /** The original value. Keep findings away from logs: they contain the data you are hiding. */
  value: string;
  /** Location inside an object, e.g. `["users", 0, "email"]`. Empty for plain text. */
  path: (string | number)[];
  /** Offset inside the text value, when the finding is part of a longer string. */
  start: number;
  end: number;
  /** 1-based line number, for text, CSV, log and NDJSON input. */
  line?: number;
}

/** A reversible replacement made by `mask()`. */
export interface Entry {
  placeholder: string;
  value: string;
  type: string;
}

export interface Masked<T> {
  /** The input with placeholders such as `[EMAIL_1]` in place of personal data. */
  value: T;
  /** Puts the original values back into any text or object that contains the placeholders. */
  restore: <U>(input: U) => U;
  /** Every placeholder and the value it stands for. */
  entries: Entry[];
}

/** Input formats the file helpers understand. */
export type Format = 'text' | 'json' | 'ndjson' | 'csv' | 'har';
