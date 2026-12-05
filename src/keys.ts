/**
 * Field names that mark their value as sensitive, after normalising
 * ("X-Api-Key", "api_key" and "apiKey" all become "apikey").
 *
 * `suffix` names also match longer names that end with them ("user_email", "refreshToken").
 * `exact` names are short or common words that only match on their own ("pin" but not "spin").
 */
const SUFFIX: Record<string, string> = {
  password: 'password',
  passwd: 'password',
  passphrase: 'password',
  passwordhash: 'password',
  passwordsalt: 'password',
  pwdhash: 'password',
  secret: 'secret',
  token: 'secret',
  apikey: 'secret',
  accesskey: 'secret',
  secretkey: 'secret',
  privatekey: 'private-key',
  authorization: 'secret',
  credential: 'secret',
  credentials: 'secret',
  cookie: 'secret',
  setcookie: 'secret',
  sessionid: 'secret',
  signature: 'secret',
  email: 'email',
  emailaddress: 'email',
  phone: 'phone',
  phonenumber: 'phone',
  mobile: 'phone',
  telephone: 'phone',
  cellphone: 'phone',
  ssn: 'ssn',
  socialsecuritynumber: 'ssn',
  nationalid: 'id',
  taxid: 'id',
  passport: 'id',
  passportnumber: 'id',
  driverslicense: 'id',
  creditcard: 'card',
  cardnumber: 'card',
  ccnumber: 'card',
  iban: 'iban',
  accountnumber: 'bank',
  bankaccount: 'bank',
  routingnumber: 'bank',
  address: 'address',
  streetaddress: 'address',
  addressline1: 'address',
  addressline2: 'address',
  street: 'address',
  postcode: 'address',
  zipcode: 'address',
  postalcode: 'address',
  birthdate: 'birthdate',
  dateofbirth: 'birthdate',
  birthday: 'birthdate',
  firstname: 'name',
  lastname: 'name',
  fullname: 'name',
  middlename: 'name',
  surname: 'name',
  givenname: 'name',
  familyname: 'name',
  displayname: 'name',
  username: 'username',
  ipaddress: 'ip',
  remoteaddr: 'ip',
  remoteaddress: 'ip',
  clientip: 'ip',
  xforwardedfor: 'ip',
  xrealip: 'ip',
  latitude: 'location',
  longitude: 'location',
};

const EXACT: Record<string, string> = {
  pwd: 'password',
  pass: 'password',
  auth: 'secret',
  sid: 'secret',
  session: 'secret',
  csrf: 'secret',
  xsrf: 'secret',
  otp: 'secret',
  pin: 'secret',
  cvv: 'card',
  cvc: 'card',
  pan: 'card',
  mail: 'email',
  tel: 'phone',
  fax: 'phone',
  dob: 'birthdate',
  zip: 'address',
  ip: 'ip',
  lat: 'location',
  lng: 'location',
  lon: 'location',
  login: 'username',
  name: '', // too generic on its own (product names, file names); listed so it is never a suffix match
};

/** Normalises a field name: lower case, letters and digits only. */
export function normaliseKey(key: string): string {
  return key.toLowerCase().replace(/[^a-z0-9]/g, '');
}

/** The kind a field name implies, or undefined when the name says nothing. */
export function kindForKey(key: string, extra?: Record<string, string | true>): string | undefined {
  const name = normaliseKey(key);
  if (!name) return undefined;
  if (extra) {
    for (const [k, kind] of Object.entries(extra)) {
      if (normaliseKey(k) === name) return kind === true ? 'secret' : kind;
    }
  }
  if (name in EXACT) return EXACT[name] || undefined;
  if (name in SUFFIX) return SUFFIX[name];
  // Longest suffix wins, so "client_ip_address" is an ip, not an address.
  let best: string | undefined;
  for (const suffix of Object.keys(SUFFIX)) {
    if (suffix.length >= 5 && name.endsWith(suffix) && (!best || suffix.length > best.length)) best = suffix;
  }
  return best ? SUFFIX[best] : undefined;
}

/** HTTP headers whose whole value is a credential. */
export const SECRET_HEADERS = new Set([
  'authorization',
  'proxyauthorization',
  'cookie',
  'setcookie',
  'xapikey',
  'apikey',
  'xauthtoken',
  'xaccesstoken',
  'xcsrftoken',
  'xxsrftoken',
  'xamzsecuritytoken',
  'xgoogapikey',
  'xsessionid',
  'xsessiontoken',
]);

const PERSON_KINDS = new Set(['email', 'phone', 'address', 'birthdate', 'username', 'ssn', 'name']);

/**
 * In a record that clearly describes a person (it has an email, phone, address... field),
 * a plain "name" field is that person's name. On its own, "name" is too generic to mask.
 */
export function personKinds(names: string[], kindOf: (name: string) => string | undefined): (string | undefined)[] {
  const kinds = names.map(kindOf);
  const person = kinds.some((kind) => kind !== undefined && PERSON_KINDS.has(kind));
  return names.map((name, i) => kinds[i] ?? (person && normaliseKey(name) === 'name' ? 'name' : undefined));
}
