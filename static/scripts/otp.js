// One-time codes, and reading them out of whatever another app or site hands over.
// A code is { issuer, name, secret, digits, algorithm, period }, plus kind and counter when
// it isn't the usual sort: kind 'counter' moves on when asked, 'steam' is Steam Guard's.

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const STEAM = '23456789BCDFGHJKMNPQRTVWXY';

export const cleanSecret = (text) => String(text || '').toUpperCase().replace(/[\s=-]/g, '');
export const isSecret = (text) => /^[A-Z2-7]{8,}$/.test(text);

function base32Decode(text) {
  const bytes = [];
  let value = 0;
  let bits = 0;
  for (const char of cleanSecret(text)) {
    const at = BASE32.indexOf(char);
    if (at === -1) continue;
    value = ((value << 5) | at) & 0xfff;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >> bits) & 0xff);
    }
  }
  return new Uint8Array(bytes);
}

function base32Encode(bytes) {
  let text = '';
  let value = 0;
  let bits = 0;
  for (const byte of bytes) {
    value = ((value << 8) | byte) & 0xfff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      text += BASE32[(value >> bits) & 31];
    }
  }
  if (bits) text += BASE32[(value << (5 - bits)) & 31];
  return text;
}

// Links say SHA1, SHA256 or SHA512; WebCrypto wants SHA-1, SHA-256 or SHA-512.
function algorithmName(value) {
  const name = String(value || 'SHA1').toUpperCase().replace(/^SHA-?/, 'SHA-');
  return ['SHA-1', 'SHA-256', 'SHA-512'].includes(name) ? name : '';
}

export const periodOf = (code) => Number(code.period) || 30;
export const secondsLeft = (code, now = Date.now()) => periodOf(code) - (Math.floor(now / 1000) % periodOf(code));

export async function generate(code, now = Date.now()) {
  const counter = code.kind === 'counter' ? Number(code.counter) || 0 : Math.floor(now / 1000 / periodOf(code));
  const message = new DataView(new ArrayBuffer(8));
  message.setBigUint64(0, BigInt(counter), false);
  const key = await crypto.subtle.importKey('raw', base32Decode(code.secret), { name: 'HMAC', hash: algorithmName(code.algorithm) || 'SHA-1' }, false, ['sign']);
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, message));
  let value = new DataView(mac.buffer).getUint32(mac[mac.length - 1] & 0x0f, false) & 0x7fffffff;
  if (code.kind === 'steam') {
    let text = '';
    for (let i = 0; i < 5; i++) {
      text += STEAM[value % STEAM.length];
      value = Math.floor(value / STEAM.length);
    }
    return text;
  }
  const digits = Number(code.digits) || 6;
  return String(value % 10 ** digits).padStart(digits, '0');
}

function make({ issuer, name, secret, digits, algorithm, period, kind, counter }) {
  const clean = cleanSecret(secret);
  const hash = algorithmName(algorithm);
  if (!isSecret(clean) || !hash) return null;
  const code = {
    issuer: String(issuer || '').trim().slice(0, 80),
    name: String(name || '').trim().slice(0, 120),
    secret: clean,
    digits: Number(digits) >= 5 && Number(digits) <= 10 ? Number(digits) : 6,
    algorithm: hash,
    period: Number(period) > 0 ? Number(period) : 30,
  };
  if (kind === 'steam' || kind === 'counter') code.kind = kind;
  if (kind === 'counter') code.counter = Math.max(0, Number(counter) || 0);
  return code;
}

function fromOtpauth(url) {
  const params = url.searchParams;
  const type = url.host || url.pathname.replace(/^\/+/, '').split('/')[0];
  const label = decodeURIComponent(url.pathname.replace(/^\/+/, '').replace(/^(totp|hotp)\//, ''));
  const split = label.indexOf(':');
  const issuer = params.get('issuer') || (split > 0 ? label.slice(0, split) : '');
  const steam = params.get('encoder') === 'steam' || /^steam$/i.test(issuer);
  return make({
    issuer: issuer || label || 'Unnamed',
    name: issuer ? label.slice(split + 1) : '',
    secret: params.get('secret'),
    digits: params.get('digits'),
    algorithm: params.get('algorithm'),
    period: params.get('period'),
    kind: type === 'hotp' ? 'counter' : steam ? 'steam' : '',
    counter: params.get('counter'),
  });
}

// Google Authenticator's export code: a protobuf message, one length-delimited field 1 per code.
function* fields(bytes) {
  let at = 0;
  const varint = () => {
    let value = 0;
    let scale = 1;
    for (;;) {
      if (at >= bytes.length) throw new Error('cut short');
      const byte = bytes[at++];
      value += (byte & 127) * scale;
      if (byte < 128) return value;
      scale *= 128;
    }
  };
  while (at < bytes.length) {
    const tag = varint();
    if ((tag & 7) === 0) yield [tag >> 3, varint()];
    else if ((tag & 7) === 2) {
      const length = varint();
      yield [tag >> 3, bytes.subarray(at, at + length)];
      at += length;
    } else throw new Error('unknown field');
  }
}

function fromMigration(url) {
  const data = Uint8Array.from(atob(url.searchParams.get('data').replace(/ /g, '+')), (c) => c.charCodeAt(0));
  const text = (bytes) => new TextDecoder().decode(bytes);
  const codes = [];
  // A big export is split over several QR codes.
  const part = { of: 1, at: 1, batch: 0 };
  for (const [field, value] of fields(data)) {
    if (field === 3) part.of = value;
    if (field === 4) part.at = value + 1;
    if (field === 5) part.batch = value;
    if (field !== 1) continue;
    const item = Object.fromEntries(fields(value));
    const label = item[2] ? text(item[2]) : '';
    const issuer = item[3]?.length ? text(item[3]) : label.includes(':') ? label.split(':')[0] : label;
    codes.push(make({
      issuer: issuer || 'Unnamed',
      name: label.includes(':') ? label.slice(label.indexOf(':') + 1) : label === issuer ? '' : label,
      secret: base32Encode(item[1]),
      algorithm: { 0: 'SHA1', 1: 'SHA1', 2: 'SHA256', 3: 'SHA512' }[item[4] || 0] || 'unsupported',
      digits: item[5] === 2 ? 8 : 6,
      kind: item[6] === 1 ? 'counter' : '',
      counter: item[7],
    }));
  }
  const read = codes.filter(Boolean);
  return { codes: read, skipped: codes.length - read.length, part };
}

export const cleanSignInCode = (value) => String(value || '').toUpperCase().replace(/O/g, '0').replace(/[IL]/g, '1').replace(/[^0-9A-F]/g, '').slice(0, 6);

/* What a QR code or pasted link means: { codes }, { signIn: 'A1B2C3' }, or null. Google
   Authenticator's also has { skipped, part: { at, of, batch } }. */
export function readLink(text) {
  try {
    const url = new URL(text.trim());
    if (url.protocol === 'otpauth:') {
      const code = fromOtpauth(url);
      return code ? { codes: [code] } : null;
    }
    if (url.protocol === 'otpauth-migration:') {
      const found = fromMigration(url);
      return found.codes.length ? found : null;
    }
    if (url.protocol === 'steam:') {
      const code = make({ issuer: 'Steam', secret: url.href.replace(/^steam:\/*/i, ''), kind: 'steam' });
      return code ? { codes: [code] } : null;
    }
    if (url.protocol === 'https:' && url.hostname === 'rotur.dev' && /^\/(link|auth)\/?$/.test(url.pathname)) {
      const signIn = cleanSignInCode(url.searchParams.get('code') || url.searchParams.get('link_code'));
      return signIn.length === 6 ? { signIn } : null;
    }
  } catch {
    // Not a link, or one that's cut short.
  }
  return null;
}

/* The codes in an export from roturAuth, Aegis, 2FAS, or a list of otpauth links.
   Returns { codes, skipped } or null when the file isn't one of those. */
export function readExport(text) {
  let found = null;
  let data = null;
  try {
    data = JSON.parse(text);
  } catch {
    const links = text.split(/\r?\n/).filter((line) => /^(otpauth(-migration)?|steam):/.test(line.trim()));
    if (links.length) found = links.flatMap((line) => readLink(line)?.codes ?? [null]);
  }
  if (Array.isArray(data?.db?.entries)) {
    found = data.db.entries.map(({ type, name, issuer, info }) => ({ totp: '', hotp: 'counter', steam: 'steam' })[type] === undefined
      ? null
      : make({ issuer: issuer || name, name: issuer ? name : '', secret: info?.secret, digits: info?.digits, algorithm: info?.algo, period: info?.period, counter: info?.counter, kind: { hotp: 'counter', steam: 'steam' }[type] }));
  } else if (Array.isArray(data?.services)) {
    found = data.services.map(({ name, secret, otp = {} }) => make({
      issuer: otp.issuer || name, name: otp.account, secret, digits: otp.digits, algorithm: otp.algorithm, period: otp.period, counter: otp.counter,
      kind: { HOTP: 'counter', STEAM: 'steam' }[otp.tokenType],
    }));
  } else if (data) {
    const list = Array.isArray(data) ? data : data.entries || data.db;
    if (Array.isArray(list)) {
      found = list.map((item) => {
        const code = item && make(item);
        if (code && Array.isArray(item.recovery)) code.recovery = item.recovery.filter((r) => typeof r?.code === 'string').map((r) => ({ code: r.code, used: !!r.used }));
        return code;
      });
    }
  }
  if (!found) return null;
  const codes = found.filter(Boolean);
  return { codes, skipped: found.length - codes.length };
}

/* Backup codes as sites print them: numbered or bulleted, one a line or in columns. */
export function readRecovery(text) {
  const seen = new Set();
  return text.split(/\r?\n|\t|,|\s{2,}/)
    .map((part) => part.trim().replace(/^(\d{1,2}[.)]|[-*•])\s+/, '').trim())
    .filter((code) => code && !seen.has(code) && seen.add(code));
}
