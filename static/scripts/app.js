import { cleanSecret, cleanSignInCode, generate, isSecret, periodOf, readExport, readLink, readRecovery, secondsLeft } from './otp.js';
import { isOffline, vault } from './vault.js';

const $ = (id) => document.getElementById(id);
const ICONS = new URL('../icons.svg', import.meta.url).pathname;
const icon = (name) => `<svg aria-hidden="true"><use href="${ICONS}#${name}"/></svg>`;
const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

function make(tag, className, text) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined) el.textContent = text;
  if (tag === 'button') el.type = 'button';
  return el;
}

/* ---------- Views ---------- */

const VIEWS = { codes: 'Codes', approve: 'Sign in a device', account: 'Account' };

function showView() {
  const name = location.hash.slice(1) in VIEWS ? location.hash.slice(1) : 'codes';
  closeMenu();
  for (const view of Object.keys(VIEWS)) $(`view-${view}`).hidden = view !== name;
  for (const link of $('tabs').children) {
    if (link.dataset.view === name) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  document.title = name === 'codes' ? 'roturAuth' : `${VIEWS[name]} · roturAuth`;
  if (name === 'approve' && matchMedia('(pointer: fine)').matches) $('approve-code').focus();
  // Once the new one is being saved it carries on.
  if (name !== 'codes' && passcode.changing && (!passcode.busy || passcode.mode === 'current')) cancelChange();
  window.scrollTo(0, 0);
}

function showCodes(part) {
  for (const id of ['codes-loading', 'codes-error', 'codes-passcode', 'codes-open']) $(id).hidden = id !== part;
}

/* ---------- Opening ---------- */

async function start() {
  showCodes('codes-loading');
  try {
    await vault.load();
    ask(vault.lock ? 'unlock' : 'choose');
  } catch (error) {
    showOpenError(error);
  }
}

function showOpenError(error) {
  const refused = error.status === 401;
  $('error-icon').setAttribute('href', `${ICONS}#${isOffline(error) ? 'wifi-off' : 'circle-alert'}`);
  $('error-title').textContent = refused ? 'Sign in again' : "Couldn't open your codes";
  $('error-text').textContent = refused ? 'Your sign-in ran out. Your codes are still there.' : `${error.message} Your codes are still there.`;
  $('error-action').textContent = refused ? 'Sign in again' : 'Try again';
  $('error-action').onclick = refused ? signOut : start;
  showCodes('codes-error');
}

async function signOut() {
  await fetch('/api/logout', { method: 'POST', credentials: 'same-origin' }).catch(() => {});
  location.replace('/?reason=signed-out');
}

/* ---------- Passcode ---------- */

/* mode: unlock; choose then confirm for a new one; current first when changing it. */
const passcode = { mode: '', digits: '', first: '', changing: false, busy: false };

const ASK = {
  unlock: { title: 'Enter your passcode', foot: 'Forgot it?' },
  choose: { title: 'Choose a passcode', hint: 'It encrypts your codes, so nobody can reset it for you.', foot: '' },
  confirm: { title: 'Enter it again', foot: 'Start again' },
  current: { title: 'Enter your current passcode', foot: 'Cancel' },
};

function ask(mode, message = '') {
  const copy = ASK[mode];
  passcode.mode = mode;
  passcode.digits = '';
  $('passcode-title').textContent = passcode.changing && mode === 'choose' ? 'Choose a new passcode' : copy.title;
  $('passcode-hint').textContent = copy.hint || '';
  $('passcode-message').textContent = message;
  $('passcode-foot').textContent = passcode.changing ? 'Cancel' : copy.foot;
  $('passcode-foot').hidden = !$('passcode-foot').textContent;
  paintDots();
  showCodes('codes-passcode');
  // So a screen reader says which step this is.
  if (!$('view-codes').hidden) $('passcode-title').focus();
}

function footPressed() {
  if (passcode.busy) return;
  if (passcode.changing) cancelChange();
  else if (passcode.mode === 'confirm') ask('choose');
  else openReset();
}

function changePasscode() {
  if (!needOpen('change your passcode')) return;
  passcode.changing = true;
  ask('current');
  location.hash = 'codes';
}

function cancelChange() {
  Object.assign(passcode, { changing: false, mode: '', digits: '', first: '' });
  showCodes('codes-open');
}

function paintDots(wrong = false) {
  const dots = $('passcode-dots');
  dots.classList.toggle('is-wrong', wrong);
  [...dots.children].forEach((dot, i) => dot.classList.toggle('is-filled', i < passcode.digits.length));
}

function shake() {
  paintDots(true);
  setTimeout(() => paintDots(), 450);
}

function press(key) {
  if (passcode.busy || $('codes-passcode').hidden || $('view-codes').hidden) return;
  if (key === 'erase') passcode.digits = passcode.digits.slice(0, -1);
  else if (passcode.digits.length < 6) {
    passcode.digits += key;
    $('passcode-message').textContent = '';
  }
  paintDots();
  say(`${passcode.digits.length} of 6`);
  if (passcode.digits.length === 6) submitPasscode();
}

async function submitPasscode() {
  const { mode, digits, changing } = passcode;
  if (mode === 'choose') {
    passcode.first = digits;
    ask('confirm');
    return;
  }
  if (mode === 'confirm' && digits !== passcode.first) {
    ask('choose', "Those didn't match. Choose it again.");
    shake();
    return;
  }
  // False once this step was left while its answer was on the way.
  const here = () => passcode.mode === mode && passcode.changing === changing;
  passcode.busy = true;
  $('codes-passcode').classList.add('is-busy');
  try {
    if (mode === 'confirm') {
      if (changing) await inTurn(() => vault.changePasscode(digits));
      else await vault.create(digits);
      passcode.first = '';
      passcode.changing = false;
      opened();
      if (changing) toast('Passcode changed');
    } else if (mode === 'current') {
      const right = await vault.matches(digits);
      if (!here()) return;
      if (right) ask('choose');
      else wrong();
    } else if (await unlock(digits)) {
      opened();
    } else if (!vault.lock) {
      ask('choose', 'Your codes were cleared on another device.');
    } else {
      wrong();
    }
  } catch (error) {
    if (error.status === 409 && changing) {
      passcode.changing = false;
      await catchUp(error);
    } else {
      passcode.digits = '';
      paintDots();
      $('passcode-message').textContent = error.message;
      // The two new entries matched; saving them is what failed.
      if (mode === 'confirm' && !changing && error.status === 400) await start();
    }
  } finally {
    passcode.busy = false;
    $('codes-passcode').classList.remove('is-busy');
  }
}

/* Tries what's loaded, then what's saved now in case the passcode was changed on another device. */
async function unlock(digits) {
  if (await vault.open(digits)) return true;
  const before = vault.lock.verifier;
  await vault.load().catch(() => {});
  return vault.lock && vault.lock.verifier !== before ? vault.open(digits) : false;
}

function wrong() {
  passcode.digits = '';
  shake();
  $('passcode-message').textContent = "That's not it. Try again.";
}

function opened() {
  passcode.mode = '';
  passcode.digits = '';
  showCodes('codes-open');
  render();
  tick();
  // It may have been locked a long time, with changes made on another device since.
  if (Date.now() - vault.loadedAt > 5000) reread();
  if (waiting) addWaiting();
}

function lock() {
  closeMenu();
  for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();
  vault.close();
  hideToast();
  $('search').value = '';
  $('code-list').replaceChildren();
  ask('unlock');
}

/* false when locked, after saying so. */
function needOpen(what) {
  if (vault.key) return true;
  location.hash = 'codes';
  toast(`Unlock your codes to ${what}`);
  return false;
}

function openReset() {
  const count = vault.sealed.length;
  $('reset-text').textContent = `Your codes are encrypted with it, so nobody can get it back, not even Rotur. The only way on is to delete ${count ? `the ${plural(count, 'code')}` : 'the codes'} saved here.`;
  $('reset-form').reset();
  $('reset-error').hidden = true;
  $('reset-dialog').showModal();
}

/* ---------- Staying up to date ---------- */

/* A save was refused because another device got there first: show what's there now. */
async function catchUp(error) {
  let fresh;
  try {
    fresh = await vault.refresh();
  } catch (failed) {
    vault.close();
    showOpenError(failed);
    return;
  }
  if (fresh === null) return;
  if (!fresh) return moved();
  showCodes('codes-open');
  render();
  toast(error.message, { danger: true });
}

/* The passcode was changed, or everything cleared, on another device. */
function moved() {
  for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();
  $('code-list').replaceChildren();
  passcode.changing = false;
  if (vault.lock) ask('unlock', 'Your passcode was changed on another device. Enter the new one.');
  else ask('choose', 'Your codes were cleared on another device.');
}

/* Shows what other devices have saved. Quiet when it can't: what's here still works. */
function reread() {
  return change(async () => {
    const fresh = await vault.refresh();
    if (fresh) render();
    else if (fresh === false) moved();
  }, { onError: () => {} });
}

/* Changes to the vault take turns. The button is busy until its own is done, so pressing it
   twice only counts once. Resolves to whether it worked. */
let turn = Promise.resolve();
function inTurn(run) {
  const mine = turn.then(run);
  turn = mine.catch(() => {});
  return mine;
}

function change(run, options = {}) {
  if (options.button?.getAttribute('aria-busy')) return Promise.resolve(false);
  options.button?.setAttribute('aria-busy', 'true');
  return inTurn(() => takeTurn(run, options));
}

async function takeTurn(run, { button, onError, onStale }) {
  const { key } = vault;
  try {
    await run();
    return true;
  } catch (error) {
    // Locked meanwhile, so there's nothing here to put right.
    if (key && !vault.key) return false;
    if (error.status === 409) {
      for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();
      await catchUp(error);
      onStale?.(error);
    } else if (onError) onError(error);
    else toast(error.message, { danger: true });
    return false;
  } finally {
    button?.removeAttribute('aria-busy');
  }
}

function cameBack() {
  if (document.hidden || !vault.key) return;
  tick();
  if (Date.now() - vault.loadedAt > 60_000 && !passcode.changing && !document.querySelector('dialog[open]')) reread();
}

/* ---------- Codes ---------- */

const COLOURS = ['#59d4b4', '#8aa2ff', '#ff86b4', '#ffc35a', '#56c6e8', '#c299cf', '#f7a46b', '#9bd45a'];
const label = (code) => code?.issuer || code?.name || 'Code';
const find = (id) => vault.codes.find((c) => c.id === id);

/* The same service always gets the same colour. */
function colourOf(code) {
  let sum = 0;
  for (const char of label(code).toLowerCase()) sum = (sum * 31 + char.codePointAt(0)) >>> 0;
  return COLOURS[sum % COLOURS.length];
}

function render(fresh = []) {
  const query = $('search').value.trim().toLowerCase();
  const shown = vault.codes.filter(({ code }) => !query || `${code?.issuer} ${code?.name}`.toLowerCase().includes(query));
  $('code-list').replaceChildren(...shown.map(({ id, code }) => (code ? tile(id, code, fresh.includes(id)) : brokenTile(id))));
  $('search-wrap').hidden = vault.codes.length < 6 && !query;
  $('add-button').hidden = !vault.codes.length;

  $('codes-empty').hidden = shown.length > 0;
  if (!vault.codes.length) {
    empty('No codes yet', 'Turn on two-factor sign-in on a site, choose “authenticator app”, then scan the QR code it shows you.', 'Add your first code', () => openAdd());
  } else if (!shown.length) {
    empty(`Nothing matches “${$('search').value.trim()}”`, '', 'Clear search', () => { $('search').value = ''; render(); $('search').focus(); });
  }
  paint();
}

function empty(title, text, action, run) {
  $('empty-title').textContent = title;
  $('empty-text').textContent = text;
  $('empty-action').textContent = action;
  $('empty-action').onclick = run;
}

function tile(id, code, fresh) {
  const li = make('li', `tile${fresh ? ' is-fresh' : ''}`);
  li.dataset.id = id;
  li.style.setProperty('--tile', colourOf(code));
  li.innerHTML = `
    <span class="tile__mark" aria-hidden="true"><svg viewBox="0 0 44 44"><circle cx="22" cy="22" r="20"/><circle cx="22" cy="22" r="20" pathLength="100"/></svg><b></b></span>
    <span class="tile__who"><strong></strong><span></span></span>
    <button class="r-icon-btn r-icon-btn--sm tile__more" type="button" aria-haspopup="menu" aria-expanded="false">${icon('ellipsis')}</button>
    <button class="tile__code" type="button"><span class="tile__digits" aria-hidden="true"></span><span class="tile__copied" aria-hidden="true">Copied</span></button>`;
  li.querySelector('b').textContent = [...label(code).trim()][0]?.toUpperCase() ?? '';
  li.querySelector('strong').textContent = label(code);
  li.querySelector('.tile__who span').textContent = code.issuer ? code.name || '' : '';
  li.querySelector('.tile__code').addEventListener('click', () => copyCode(id, li));
  if (code.kind === 'counter') {
    li.classList.add('tile--counter');
    const next = make('button', 'r-icon-btn r-icon-btn--sm tile__next');
    next.innerHTML = icon('refresh-cw');
    next.setAttribute('aria-label', `Next ${label(code)} code`);
    next.title = 'Next code';
    next.addEventListener('click', () => change(async () => {
      const now = find(id)?.code;
      if (!now) return;
      await vault.save(id, { ...now, counter: (Number(now.counter) || 0) + 1 });
      paint();
    }, { button: next }));
    li.append(next);
  }
  const left = code.recovery?.filter((r) => !r.used).length;
  if (code.recovery?.length) {
    const spare = make('button', 'tile__spare', left ? `${plural(left, 'backup code')} left` : 'No backup codes left');
    spare.addEventListener('click', () => openRecovery(id));
    li.append(spare);
  }
  addMore(li, id, label(code));
  return li;
}

function brokenTile(id) {
  const li = make('li', 'tile tile--broken');
  li.dataset.id = id;
  li.innerHTML = `<span class="tile__mark">${icon('circle-alert')}</span><span class="tile__who"><strong>This one can't be read</strong><span>It was saved with another passcode.</span></span>
    <button class="r-icon-btn r-icon-btn--sm tile__more" type="button" aria-haspopup="menu" aria-expanded="false">${icon('ellipsis')}</button>`;
  addMore(li, id, 'the unreadable code');
  return li;
}

function addMore(li, id, name) {
  const more = li.querySelector('.tile__more');
  more.setAttribute('aria-label', `More for ${name}`);
  more.addEventListener('click', (event) => {
    event.stopPropagation();
    toggleMenu(id, more);
  });
}

const spaced = (text) => (text.length > 5 ? `${text.slice(0, Math.ceil(text.length / 2))} ${text.slice(Math.ceil(text.length / 2))}` : text);

async function paint() {
  await Promise.all([...$('code-list').children].map(async (li) => {
    const code = find(li.dataset.id)?.code;
    if (!code) return;
    const text = await generate(code).catch(() => '');
    const digits = li.querySelector('.tile__digits');
    const button = li.querySelector('.tile__code');
    button.disabled = !text;
    if (digits.dataset.text !== text) {
      // Each digit rolls in when a code replaces another, not the first time it's drawn.
      const rolls = digits.dataset.text !== undefined;
      digits.dataset.text = text;
      digits.replaceChildren(...[...(spaced(text) || 'Can’t make a code')].map((char, i) => {
        const span = make('span', char === ' ' ? 'gap' : rolls && text ? 'rolls' : '', char);
        span.style.setProperty('--i', i);
        return span;
      }));
      button.setAttribute('aria-label', `Copy the ${label(code)} code, ${[...text].join(' ')}`);
    }
    if (code.kind === 'counter') return;
    const left = secondsLeft(code);
    li.style.setProperty('--left', (left / periodOf(code)) * 100);
    li.classList.toggle('is-ending', left <= 5);
  }));
}

let ticking;
function tick() {
  clearTimeout(ticking);
  if (!vault.key) return;
  paint();
  ticking = setTimeout(tick, 1000 - (Date.now() % 1000));
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    toast(`Your browser didn't allow copying. It's ${text}.`, { danger: true });
    return false;
  }
}

async function copyCode(id, li) {
  const entry = find(id);
  if (!entry?.code || !await copyText(await generate(entry.code))) return;
  li.classList.add('is-copied');
  say(`Copied the ${label(entry.code)} code`);
  setTimeout(() => li.classList.remove('is-copied'), 1200);
}

/* ---------- Adding ---------- */

/* Codes scanned while locked, added once it's open. */
let waiting = null;

async function addCodes(found, { skipped = 0, part } = {}) {
  const have = new Map(vault.codes.filter((c) => c.code).map(({ code }) => [cleanSecret(code.secret), code]));
  const fresh = [];
  for (const code of found) {
    if (have.has(code.secret)) continue;
    have.set(code.secret, code);
    fresh.push(code);
  }
  const already = found.length - fresh.length;
  if (!fresh.length && !(part?.of > 1)) throw new Error(found.length === 1 ? `That's already here, as ${label(have.get(found[0].secret))}.` : 'All of those are already here.');
  const ids = fresh.length ? await vault.addAll(fresh) : [];
  $('search').value = '';
  render(ids);
  const missed = skipped ? `. ${skipped} couldn't be read` : '';
  const said = `${fresh.length === 1 ? `Added ${label(fresh[0])}` : `Added ${plural(fresh.length, 'code')}`}${already ? `. ${already} already here` : ''}${missed}`;
  if (part?.of > 1 && nextPart(part)) {
    if (missed) toast(said, { danger: true });
    return;
  }
  $('add-dialog').close();
  location.hash = 'codes';
  toast(said, { danger: !!missed });
}

/* Which QR codes of a big Google Authenticator export have been scanned. Keeps the camera
   going and says how many are left, or false once that was the last. */
let batch = { id: null, seen: new Set() };
function nextPart({ at, of, batch: id }) {
  if (batch.id !== id) batch = { id, seen: new Set() };
  batch.seen.add(at);
  if (batch.seen.size >= of) {
    batch = { id: null, seen: new Set() };
    return false;
  }
  location.hash = 'codes';
  if (!$('add-dialog').open) openAdd();
  $('scan-hint').dataset.text = `That was ${batch.seen.size} of ${of}. Show the next QR code.`;
  showScan(true);
  return true;
}

function addWaiting() {
  const { codes, ...rest } = waiting;
  return change(async () => {
    await addCodes(codes, rest);
    waiting = null;
  }, {
    onError: (error) => {
      if (error.status === undefined) {
        waiting = null;
        toast(error.message, { danger: true });
      } else toast(error.message, { danger: true, action: ['Try again', () => { if (waiting && vault.key) addWaiting(); }] });
    },
  });
}

/* A QR code from the camera, a picture or the clipboard. Throws what to tell the person. */
async function useLink(text) {
  const found = readLink(text);
  if (!found) throw new Error("That QR code isn't for signing in to anything.");
  if (found.signIn) {
    $('add-dialog').close();
    location.hash = 'approve';
    setSignInCode(found.signIn);
    $('approve-submit').focus();
    return;
  }
  if (!vault.key) {
    waiting = found;
    $('add-dialog').close();
    location.hash = 'codes';
    toast(`Unlock your codes to add ${found.codes.length === 1 ? label(found.codes[0]) : 'those'}`);
    return;
  }
  let problem;
  await change(() => addCodes(found.codes, found), { onError: (error) => { problem = error; } });
  if (problem) throw problem;
}

let scanner = null;
let scanning = null;
let retry;

function openAdd({ device = false } = {}) {
  closeMenu();
  $('add-title').textContent = device ? 'Scan the device’s code' : 'Add a code';
  $('show-key').hidden = device;
  $('scan-hint').dataset.text = device ? 'Point your camera at the QR code on the device.' : 'Point your camera at the QR code the site shows you.';
  $('add-key').reset();
  $('key-error').hidden = true;
  $('add-dialog').showModal();
  showScan(true);
}

function showScan(on) {
  $('add-scan').hidden = !on;
  $('add-key').hidden = on;
  if (on) startCamera();
  else {
    stopCamera();
    $('key-issuer').focus();
  }
}

function scanHint(text = $('scan-hint').dataset.text, wrong = false) {
  $('scan-hint').textContent = text;
  $('scan-hint').className = wrong ? 'r-error' : 'r-hint';
}

const wantsCamera = () => $('add-dialog').open && !$('add-scan').hidden;

function reader() {
  if (!window.Html5Qrcode) throw new Error('The scanner is still loading. Try again in a moment.');
  scanner ??= new window.Html5Qrcode('scanner', { verbose: false });
  return scanner;
}

async function startCamera() {
  await stopCamera();
  if (!wantsCamera()) return;
  scanHint();
  $('scanner').hidden = !navigator.mediaDevices?.getUserMedia;
  if ($('scanner').hidden) {
    scanHint('No camera here. Use a screenshot of the QR code, or paste one.');
    return;
  }
  let done = false;
  const box = (w, h) => { const side = Math.max(60, Math.floor(Math.min(w, h) * 0.7)); return { width: side, height: side }; };
  const mine = (async () => reader().start({ facingMode: 'environment' }, { fps: 10, qrbox: box }, async (text) => {
    if (done) return;
    done = true;
    await stopCamera();
    try {
      await useLink(text);
    } catch (error) {
      scanHint(error.message, true);
      retry = setTimeout(startCamera, 2500);
    }
  }, () => {}))();
  scanning = mine;
  try {
    await mine;
  } catch (error) {
    if (scanning !== mine) return;
    scanning = null;
    $('scanner').hidden = true;
    scanHint(/permission|notallowed/i.test(String(error?.name || error))
      ? "Your browser isn't letting roturAuth use the camera. Allow it in the site's settings, or use a screenshot."
      : 'No camera found. Use a screenshot of the QR code, or paste one.');
  }
}

/* Stopping takes a moment, and the camera can't be started again until it's done. */
let stopping = Promise.resolve();
function stopCamera() {
  clearTimeout(retry);
  const running = scanning;
  scanning = null;
  if (running) stopping = stopping.then(() => running).then(() => scanner.stop()).catch(() => {});
  return stopping;
}

async function readImage(file) {
  if (!file) return;
  await stopCamera();
  try {
    const text = await reader().scanFile(file, false).catch(() => { throw new Error("Couldn't find a QR code in that picture. Try a sharper one."); });
    await useLink(text);
  } catch (error) {
    scanHint(error.message, true);
  }
  $('qr-file').value = '';
}

async function addKey(event) {
  event.preventDefault();
  const secret = cleanSecret($('key-secret').value);
  const fail = (message, field) => {
    $('key-error').textContent = message;
    $('key-error').hidden = false;
    field?.setAttribute('aria-invalid', 'true');
    field?.focus();
  };
  $('key-error').hidden = true;
  for (const field of [$('key-issuer'), $('key-secret')]) field.removeAttribute('aria-invalid');
  const issuer = $('key-issuer').value.trim();
  if (!issuer) return fail('Say which service it’s for.', $('key-issuer'));
  if (!isSecret(secret)) return fail(secret ? 'That key isn’t right. Keys only have the letters A to Z and the numbers 2 to 7.' : 'Enter the setup key the site shows under its QR code.', $('key-secret'));
  const kind = $('key-kind').value;
  const code = { issuer, name: $('key-name').value.trim(), secret, digits: Number($('key-digits').value), algorithm: $('key-algorithm').value, period: Number($('key-period').value), ...(kind && { kind }), ...(kind === 'counter' && { counter: 0 }) };
  await change(() => addCodes([code]), { button: event.submitter, onError: (error) => fail(error.message, $('key-secret')) });
}

/* ---------- Rename, backup codes, delete ---------- */

let editing = null;

function openEdit(id) {
  editing = id;
  const { code } = find(id);
  $('edit-issuer').value = code.issuer || '';
  $('edit-name').value = code.name || '';
  $('edit-error').hidden = true;
  $('edit-dialog').showModal();
  $('edit-issuer').select();
}

async function saveEdit(event) {
  event.preventDefault();
  const issuer = $('edit-issuer').value.trim();
  const error = (message) => { $('edit-error').textContent = message; $('edit-error').hidden = false; };
  if (!issuer) return error('Say which service it’s for.');
  await change(async () => {
    await vault.save(editing, { ...find(editing).code, issuer, name: $('edit-name').value.trim() });
    $('edit-dialog').close();
    render([editing]);
  }, { button: event.submitter, onError: (e) => error(e.message) });
}

function openRecovery(id) {
  editing = id;
  const { code } = find(id);
  $('recovery-title').textContent = `${label(code)} backup codes`;
  showRecovery(!code.recovery?.length);
  $('recovery-dialog').showModal();
}

function showRecovery(edit) {
  const list = find(editing).code.recovery || [];
  $('recovery-view').hidden = edit;
  $('recovery-form').hidden = !edit;
  $('recovery-error').hidden = true;
  if (edit) {
    $('recovery-text').value = list.map((r) => r.code).join('\n');
    return;
  }
  $('recovery-list').replaceChildren(...list.map((item) => {
    const li = make('li', item.used ? 'is-used' : '');
    const copy = make('button', 'recovery__code', item.code);
    copy.title = 'Copy';
    copy.addEventListener('click', async () => { if (await copyText(item.code)) toast('Copied. Tick it off once you’ve used it'); });
    const used = make('label', 'r-check');
    const box = make('input');
    box.type = 'checkbox';
    box.checked = item.used;
    box.addEventListener('change', async () => {
      const id = editing;
      const used = box.checked;
      // Read when its turn comes, so ticking two quickly keeps both.
      const ok = await change(async () => {
        const { code: now } = find(id);
        await vault.save(id, { ...now, recovery: now.recovery.map((r) => (r.code === item.code ? { ...r, used } : r)) });
      });
      if (!ok) box.checked = !used;
      else {
        li.classList.toggle('is-used', box.checked);
        render();
      }
    });
    used.append(box, 'Used');
    li.append(copy, used);
    return li;
  }));
}

async function saveRecovery(event) {
  event.preventDefault();
  const id = editing;
  const list = readRecovery($('recovery-text').value);
  const error = (message) => { $('recovery-error').textContent = message; $('recovery-error').hidden = false; };
  if (!list.length && !find(id).code.recovery?.length) return error('Paste at least one code.');
  await change(async () => {
    const { code } = find(id);
    const used = new Set(code.recovery?.filter((r) => r.used).map((r) => r.code));
    await vault.save(id, { ...code, recovery: list.map((text) => ({ code: text, used: used.has(text) })) });
    render();
    if (list.length) showRecovery(false);
    else $('recovery-dialog').close();
  }, { button: event.submitter, onError: (e) => error(e.message) });
}

function openDelete(id) {
  editing = id;
  const { code } = find(id);
  $('delete-title').textContent = code ? `Delete ${label(code)}?` : 'Delete this?';
  $('delete-text').textContent = code
    ? `Turn off two-factor sign-in on ${label(code)} first, or you could be locked out of it.${code.recovery?.length ? ' Its backup codes go too.' : ''}`
    : "Nothing can read it, so you won't lose a working code.";
  $('delete-dialog').showModal();
}

/* Undo stays on offer until it works: this may be the only copy of the code. */
function offerUndo(entry, message, danger) {
  const again = (error) => offerUndo(entry, error.message, true);
  toast(message, { danger, action: ['Undo', () => change(async () => {
    if (!vault.key) throw new Error(`Unlock your codes to put ${label(entry.code)} back`);
    await vault.putBack(entry);
    render([entry.id]);
  }, { onError: again, onStale: again })] });
}

async function deleteCode() {
  const entry = find(editing);
  await change(async () => {
    await vault.remove(entry.id);
    $('delete-dialog').close();
    render();
    offerUndo(entry, `Deleted ${label(entry.code)}`);
  }, { button: $('delete-submit') });
}

/* ---------- Files ---------- */

async function importFile(file) {
  $('import-file').value = '';
  if (!file) return;
  const found = readExport(await file.text());
  if (!found) return toast("Couldn't read that file. If the export is encrypted, export it again without a password.", { danger: true });
  if (!found.codes.length) return toast('There are no codes in that file.', { danger: true });
  await change(async () => {
    await addCodes(found.codes, found);
  });
}

function exportFile() {
  if (!needOpen('export them')) return;
  const entries = vault.codes.filter((c) => c.code).map(({ id, code }) => ({ id, ...code }));
  const link = make('a');
  link.href = URL.createObjectURL(new Blob([JSON.stringify({ version: 1, exported: new Date().toISOString(), entries }, null, 2)], { type: 'application/json' }));
  link.download = `roturauth-${new Date().toISOString().slice(0, 10)}.json`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  toast(`Exported ${plural(entries.length, 'code')}`);
}

/* ---------- Signing in a device ---------- */

function setSignInCode(value) {
  const code = cleanSignInCode(value);
  $('approve-code').value = code;
  [...$('boxes').querySelectorAll('b')].forEach((box, i) => {
    box.textContent = code[i] || '';
    box.classList.toggle('is-next', i === Math.min(code.length, 5));
  });
  $('approve-submit').disabled = code.length < 6;
}

/* ---------- Colour ---------- */

function drawSwatches() {
  const { accent } = window;
  $('swatches').replaceChildren(...accent.swatches.map(({ hex, name }) => {
    const button = make('button', 'r-swatch');
    button.setAttribute('role', 'radio');
    button.setAttribute('aria-checked', String(hex === accent.current));
    button.setAttribute('aria-label', name);
    button.style.setProperty('--swatch', hex);
    button.addEventListener('click', () => {
      accent.set(hex);
      drawSwatches();
      $('swatches').querySelector('[aria-checked="true"]').focus();
    });
    return button;
  }));
}

/* ---------- Menu ---------- */

let menuFor = null;

function toggleMenu(id, button) {
  const again = menuFor === button;
  closeMenu();
  if (again) return;
  menuFor = button;
  button.setAttribute('aria-expanded', 'true');
  const readable = !!find(id).code;
  for (const [name, run] of [['recovery', openRecovery], ['edit', openEdit], ['delete', openDelete]]) {
    $(`menu-${name}`).parentElement.hidden = !readable && name !== 'delete';
    $(`menu-${name}`).onclick = () => { closeMenu(); run(id); };
  }
  const menu = $('code-menu');
  menu.hidden = false;
  const box = button.getBoundingClientRect();
  const below = box.bottom + menu.offsetHeight + 12 < innerHeight;
  menu.style.top = `${scrollY + (below ? box.bottom + 6 : box.top - menu.offsetHeight - 6)}px`;
  menu.style.left = `${Math.max(12, box.right - menu.offsetWidth)}px`;
  menu.querySelector('li:not([hidden]) button').focus();
}

function closeMenu() {
  if ($('code-menu').hidden) return;
  if ($('code-menu').contains(document.activeElement)) menuFor.focus();
  $('code-menu').hidden = true;
  menuFor.setAttribute('aria-expanded', 'false');
  menuFor = null;
}

function menuKeys(event) {
  const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
  if (event.key === 'Tab') closeMenu();
  if (!step) return;
  event.preventDefault();
  const items = [...event.currentTarget.querySelectorAll('li:not([hidden]) button')];
  items[(items.indexOf(document.activeElement) + step + items.length) % items.length].focus();
}

/* ---------- Toasts ---------- */

/* Read out by screen readers without anything on screen. */
function say(text) {
  $('said').textContent = text;
}

let toastTimer;
function toast(message, { danger, action } = {}) {
  const region = $('toasts');
  const el = make('div', `r-toast${danger ? ' r-toast--danger' : ''}`);
  el.innerHTML = icon(danger ? 'circle-alert' : 'check');
  el.append(make('span', '', message));
  if (action) {
    const button = make('button', 'r-link-btn toast__action', action[0]);
    button.addEventListener('click', () => { hideToast(); action[1](); });
    el.append(button);
  }
  // Shown again each time so it sits above a dialog opened since the last one.
  if (region.matches?.(':popover-open')) region.hidePopover();
  region.showPopover?.();
  region.replaceChildren(el);
  clearTimeout(toastTimer);
  toastTimer = setTimeout(hideToast, action ? 12000 : danger ? 8000 : 4000);
}

function hideToast() {
  const region = $('toasts');
  region.replaceChildren();
  if (region.matches?.(':popover-open')) region.hidePopover();
}

/* ---------- Wiring ---------- */

$('numpad').addEventListener('click', (event) => {
  const key = event.target.closest('button');
  if (key) press('erase' in key.dataset ? 'erase' : key.dataset.digit);
});
$('passcode-foot').addEventListener('click', footPressed);
document.addEventListener('keydown', (event) => {
  if (event.metaKey || event.ctrlKey || event.altKey || document.querySelector('dialog[open]')) return;
  if (/^[0-9]$/.test(event.key)) press(event.key);
  else if (event.key === 'Backspace') press('erase');
  else if (event.key === 'Escape') closeMenu();
});

$('lock').addEventListener('click', lock);
$('add-button').addEventListener('click', () => openAdd());
$('search').addEventListener('input', () => render());

$('show-key').addEventListener('click', () => { if (needOpen('add one')) showScan(false); });
$('show-scan').addEventListener('click', () => showScan(true));
$('add-key').addEventListener('submit', addKey);
$('add-dialog').addEventListener('close', stopCamera);
$('qr-file').addEventListener('change', (event) => readImage(event.target.files[0]));
document.addEventListener('paste', (event) => {
  if (!wantsCamera()) return;
  const image = [...event.clipboardData.files].find((file) => file.type.startsWith('image/'));
  const text = event.clipboardData.getData('text');
  if (image) readImage(image);
  else if (text) useLink(text).catch(() => scanHint("That isn't a QR code or a setup link.", true));
});
$('add-dialog').addEventListener('dragover', (event) => event.preventDefault());
$('add-dialog').addEventListener('drop', (event) => { event.preventDefault(); if (wantsCamera()) readImage(event.dataTransfer.files[0]); });

$('edit-form').addEventListener('submit', saveEdit);
$('recovery-form').addEventListener('submit', saveRecovery);
$('recovery-change').addEventListener('click', () => { showRecovery(true); $('recovery-text').focus(); });
$('delete-submit').addEventListener('click', deleteCode);
$('reset-form').addEventListener('submit', (event) => {
  event.preventDefault();
  change(async () => {
    await vault.reset($('reset-name').value.trim().replace(/^@/, ''));
    $('reset-dialog').close();
    ask('choose');
  }, { button: event.submitter, onError: (error) => { $('reset-error').textContent = error.message; $('reset-error').hidden = false; } });
});

$('approve-code').addEventListener('input', (event) => setSignInCode(event.target.value));
$('approve-scan').addEventListener('click', () => openAdd({ device: true }));
$('approve-form').addEventListener('submit', () => setTimeout(() => setSignInCode(''), 500));

$('change-passcode').addEventListener('click', changePasscode);
$('import').addEventListener('click', () => { if (needOpen('import more')) $('import-file').click(); });
$('import-file').addEventListener('change', (event) => importFile(event.target.files[0]));
$('backup').addEventListener('click', exportFile);
$('sign-out').addEventListener('click', signOut);
$('account-menu').signOut = signOut;

$('code-menu').addEventListener('keydown', menuKeys);
document.addEventListener('click', closeMenu);
addEventListener('resize', closeMenu);
for (const dialog of document.querySelectorAll('dialog')) {
  dialog.addEventListener('mousedown', (event) => { if (event.target === dialog) dialog.close(); });
  dialog.addEventListener('click', (event) => { if (event.target.closest('[data-close]')) dialog.close(); });
}

const online = () => { $('offline-note').hidden = navigator.onLine; };
addEventListener('online', online);
addEventListener('offline', online);
document.addEventListener('visibilitychange', cameBack);
addEventListener('hashchange', showView);

if ('serviceWorker' in navigator) navigator.serviceWorker.register('/static/sw.js').catch(() => {});
online();
drawSwatches();
setSignInCode('');
showView();
start();
