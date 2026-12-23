// The vault: what's in the person's Rotur files, and the key that opens it.
// PBKDF2-SHA-256 of the passcode is the AES-GCM key, and the SHA-256 of that key is stored as
// the verifier, so a wrong passcode is caught before decrypting. The server only ever sees
// the verifier and ciphertext. The key lives in memory: a reload or Lock asks again.

const ITERATIONS = 600000;

export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

export const isOffline = (error) => error.status === 0 && !navigator.onLine;

async function api(path, options = {}) {
  let res;
  try {
    res = await fetch(path, { credentials: 'same-origin', ...options });
  } catch {
    throw new ApiError(navigator.onLine ? "Couldn't reach roturAuth. Try again in a moment." : "You're offline. Reconnect and try again.", 0);
  }
  const data = await res.json().catch(() => null);
  if (!res.ok) throw new ApiError(data?.error || `Something went wrong on our side (${res.status}). Try again.`, res.status);
  return data;
}

const post = (path, body) => api(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
const unhex = (text) => new Uint8Array((text.match(/../g) || []).map((h) => parseInt(h, 16)));

async function deriveKey(passcode, salt, iterations) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(passcode), 'PBKDF2', false, ['deriveBits']);
  const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: unhex(salt), iterations, hash: 'SHA-256' }, base, 256));
  const verifier = hex(new Uint8Array(await crypto.subtle.digest('SHA-256', bits)));
  const key = await crypto.subtle.importKey('raw', bits, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  bits.fill(0);
  return { key, verifier };
}

async function newLock(passcode) {
  const salt = hex(crypto.getRandomValues(new Uint8Array(32)));
  const { key, verifier } = await deriveKey(passcode, salt, ITERATIONS);
  return { key, lock: { salt, verifier, iterations: ITERATIONS } };
}

async function encrypt(key, id, code) {
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, new TextEncoder().encode(JSON.stringify(code)));
  return { id, nonce: hex(nonce), ciphertext: hex(new Uint8Array(sealed)) };
}

async function decrypt(key, entry) {
  try {
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unhex(entry.nonce) }, key, unhex(entry.ciphertext));
    return JSON.parse(new TextDecoder().decode(plain));
  } catch {
    return null;
  }
}

export const vault = {
  /* { salt, verifier, iterations }, or null before a passcode is chosen. */
  lock: null,
  key: null,
  loadedAt: 0,
  /* As saved: { id, nonce, ciphertext }. */
  sealed: [],
  /* While open: { id, sealed, code }, code null when it can't be read. */
  codes: [],

  async load() {
    const data = await api('/api/vault');
    this.loadedAt = Date.now();
    this.lock = data.setup ? { salt: data.salt, verifier: data.verifier, iterations: data.iterations || 100000 } : null;
    this.sealed = data.entries || [];
  },

  async create(passcode) {
    const { key, lock } = await newLock(passcode);
    await post('/api/setup', lock);
    Object.assign(this, { key, lock, sealed: [], codes: [] });
  },

  async matches(passcode) {
    const { verifier } = await deriveKey(passcode, this.lock.salt, this.lock.iterations);
    return verifier === this.lock.verifier;
  },

  /* false when the passcode is wrong. */
  async open(passcode) {
    const { key, verifier } = await deriveKey(passcode, this.lock.salt, this.lock.iterations);
    if (verifier !== this.lock.verifier) return false;
    this.key = key;
    await this.read();
    return true;
  },

  async read() {
    const { key } = this;
    if (!key) return;
    const known = new Map(this.codes.map((c) => [c.id, c]));
    const codes = await Promise.all(this.sealed.map(async (sealed) => {
      const old = known.get(sealed.id);
      return old?.code && old.sealed.nonce === sealed.nonce ? old : { id: sealed.id, sealed, code: await decrypt(key, sealed) };
    }));
    // Locked while it was decrypting: leave nothing readable behind.
    if (this.key === key) this.codes = codes;
  },

  close() {
    this.sealed = this.codes.map((c) => c.sealed);
    this.key = null;
    this.codes = [];
  },

  /* Reads what's saved now. false when the passcode has changed, which locks it, and null
     when it was locked meanwhile. */
  async refresh() {
    const { key } = this;
    const before = this.lock.verifier;
    await this.load();
    if (!key || this.key !== key) return null;
    if (this.lock?.verifier !== before) {
      this.key = null;
      this.codes = [];
      return false;
    }
    await this.read();
    return this.key === key ? true : null;
  },

  /* These leave the list alone if it was locked while saving: what's saved is read again
     when it's opened. */
  async save(id, code) {
    const { key } = this;
    const sealed = await encrypt(key, id, code);
    const old = this.codes.find((c) => c.id === id);
    await post('/api/entry', { ...sealed, from: old?.sealed.nonce ?? '', verifier: this.lock.verifier });
    if (this.key !== key) return;
    if (old) Object.assign(old, { sealed, code });
    else this.codes.push({ id, sealed, code });
  },

  async addAll(codes) {
    const { key } = this;
    const fresh = await Promise.all(codes.map(async (code) => {
      const id = crypto.randomUUID();
      return { id, code, sealed: await encrypt(key, id, code) };
    }));
    await post('/api/entries', { entries: fresh.map((f) => f.sealed), verifier: this.lock.verifier });
    if (this.key === key) this.codes.push(...fresh);
    return fresh.map((f) => f.id);
  },

  /* Puts back an entry just deleted. Encrypted again when it can be read, in case the passcode was changed since. */
  async putBack(entry) {
    const { key } = this;
    const sealed = entry.code ? await encrypt(key, entry.id, entry.code) : entry.sealed;
    await post('/api/entry', { ...sealed, from: '', verifier: this.lock.verifier });
    if (this.key === key) this.codes.push({ ...entry, sealed });
  },

  async remove(id) {
    const { nonce } = this.codes.find((c) => c.id === id).sealed;
    await api(`/api/entry?${new URLSearchParams({ id, from: nonce })}`, { method: 'DELETE' });
    this.codes = this.codes.filter((c) => c.id !== id);
  },

  /* Every entry is encrypted again and saved in one go. One that can't be read stays as it is. */
  async changePasscode(passcode) {
    const { key, lock } = await newLock(passcode);
    const before = this.codes.map((entry) => ({ ...entry }));
    const codes = await Promise.all(before.map(async (entry) => {
      const code = entry.code ?? await decrypt(this.key, entry.sealed);
      return { id: entry.id, code, sealed: code ? await encrypt(key, entry.id, code) : entry.sealed };
    }));
    const entries = codes.map(({ sealed }, i) => ({ ...sealed, from: before[i].sealed.nonce }));
    await post('/api/passcode', { ...lock, current: this.lock.verifier, entries });
    Object.assign(this, { key, lock, codes });
  },

  async reset(username) {
    await post('/api/reset', { username });
    Object.assign(this, { key: null, lock: null, sealed: [], codes: [] });
  },
};
