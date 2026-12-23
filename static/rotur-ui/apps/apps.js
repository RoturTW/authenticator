// What ties the apps together, as two elements any page can use:
//
//   <rotur-account app="drive" user="ada"></rotur-account>
//     The account menu, for the top right of every page: who's signed in, the
//     app's own items, the person's pinned and recent apps, and signing out.
//     Without `user` it has just the apps. `app` is the id of the app
//     it's in (see catalogue.js). `avatar` and `note` (a line under the name)
//     are optional attributes; these are properties:
//       items    [{ label, icon, href (and newTab) or action, note, count, danger, control }], or '-' for a line
//       signOut  what "Sign out" does; without it there's no such item
//       words    translations of WORDS
//
//   <rotur-elsewhere app="fm" user="ada"></rotur-elsewhere>
//     Links to the same person in the other apps, for a profile page.
//
// Needs apps.css. Loading this also makes motifs hop when they're pressed.

import { APPS } from './catalogue.js'

const MARK =
  '<svg viewBox="0 0 256.35 256.35" fill="currentColor" aria-hidden="true"><g transform="translate(-111.82 -51.82)">' +
  '<path d="M216.61633,118.4302c65.14033,-24.73973 128.41622,-17.22949 141.33067,16.77456c12.91446,34.00406 -29.42298,81.62532 -94.5633,106.36505c-65.14033,24.73973 -128.41622,17.22949 -141.33067,-16.77456c-12.91446,-34.00406 29.42298,-81.62532 94.5633,-106.36505zM139.87089,218.02819c9.7969,25.79544 62.56817,29.68101 117.86796,8.67862c55.29979,-21.00238 92.18718,-58.93952 82.39029,-84.73497c-9.7969,-25.79544 -62.56817,-29.68101 -117.86796,-8.67862c-55.29979,21.00238 -92.18718,58.93952 -82.39029,84.73497z"/>' +
  '<path d="M305.01287,190.53406c-11.14493,68.78304 -49.28692,119.82647 -85.19253,114.00868c-35.90561,-5.81779 -55.97811,-66.29371 -44.8332,-135.07675c11.14493,-68.78304 49.28692,-119.82646 85.19253,-114.00867c35.90562,5.81779 55.97811,66.29371 44.83319,135.07676zM257.13121,74.27157c-27.23796,-4.41337 -56.98859,39.34512 -66.44989,97.73734c-9.4613,58.39221 4.94954,109.30619 32.18749,113.71957c27.23796,4.41337 56.98859,-39.34512 66.44989,-97.73734c9.4613,-58.39221 -4.94954,-109.30619 -32.18749,-113.71957z"/>' +
  '<path d="M198.37084,231.03578c-53.99541,-44.0433 -79.12932,-102.59697 -56.13815,-130.78323c22.99117,-28.18627 85.4011,-15.33161 139.3965,28.7117c53.99541,44.0433 79.12929,102.59695 56.13814,130.78324c-22.99117,28.18627 -85.40109,15.33161 -139.3965,-28.7117zM322.99795,247.70029c17.44106,-21.38208 -5.57958,-69.02613 -51.41808,-106.41595c-45.83849,-37.38983 -97.13672,-50.36669 -114.57778,-28.9846c-17.44106,21.38208 5.57958,69.02613 51.41808,106.41595c45.83849,37.38983 97.13672,50.36669 114.57778,28.9846z"/>' +
  '</g></svg>'

const COLUMNS = 4
const SHOWN = COLUMNS * 2

/* Lucide's drawings, for the items. */
const ICONS = {
  user: '<path d="M19 21v-2a4 4 0 0 0-4-4H9a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>',
  users: '<path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/>',
  settings: '<path d="M20 7h-9"/><path d="M14 17H5"/><circle cx="17" cy="17" r="3"/><circle cx="7" cy="7" r="3"/>',
  shield: '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>',
  calendar: '<path d="M8 2v4"/><path d="M16 2v4"/><rect width="18" height="18" x="3" y="4" rx="2"/><path d="M3 10h18"/>',
  trophy: '<path d="M6 9H4.5a2.5 2.5 0 0 1 0-5H6"/><path d="M18 9h1.5a2.5 2.5 0 0 0 0-5H18"/><path d="M4 22h16"/><path d="M9 22v-3a3 3 0 0 1 6 0v3"/><path d="M18 2H6v7a6 6 0 0 0 12 0V2Z"/>',
  bookmark: '<path d="m19 21-7-4-7 4V5a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2v16z"/>',
  chart: '<path d="M3 3v16a2 2 0 0 0 2 2h16"/><path d="m19 9-5 5-4-4-3 3"/>',
  crown: '<path d="M11.56 3.27a.5.5 0 0 1 .88 0L15.39 8.87a1 1 0 0 0 1.52.29L21.18 5.5a.5.5 0 0 1 .8.52l-2.83 10.25a1 1 0 0 1-.96.73H5.81a1 1 0 0 1-.96-.73L2.02 6.02a.5.5 0 0 1 .8-.52l4.27 3.66a1 1 0 0 0 1.52-.29z"/><path d="M5 21h14"/>',
  building: '<path d="M6 22V4a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v18Z"/><path d="M6 12H4a2 2 0 0 0-2 2v6a2 2 0 0 0 2 2h2"/><path d="M18 9h2a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2h-2"/><path d="M10 6h4"/><path d="M10 10h4"/><path d="M10 14h4"/>',
  palette: '<circle cx="13.5" cy="6.5" r=".5" fill="currentColor"/><circle cx="17.5" cy="10.5" r=".5" fill="currentColor"/><circle cx="8.5" cy="7.5" r=".5" fill="currentColor"/><circle cx="6.5" cy="12.5" r=".5" fill="currentColor"/><path d="M12 2a10 10 0 1 0 0 20 1.6 1.6 0 0 0 1.6-1.7c0-.4-.2-.8-.4-1.1a1.6 1.6 0 0 1 1.2-2.7h2A5.6 5.6 0 0 0 22 11c0-5-4.5-9-10-9z"/>',
  book: '<path d="M12 7v14"/><path d="M3 18a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h5a4 4 0 0 1 4 4 4 4 0 0 1 4-4h5a1 1 0 0 1 1 1v13a1 1 0 0 1-1 1h-6a3 3 0 0 0-3 3 3 3 0 0 0-3-3z"/>',
  bag: '<path d="M6 2 3 6v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V6l-3-4Z"/><path d="M3 6h18"/><path d="M16 10a4 4 0 0 1-8 0"/>',
  plus: '<path d="M5 12h14"/><path d="M12 5v14"/>',
  undo: '<path d="M9 14 4 9l5-5"/><path d="M4 9h10.5a5.5 5.5 0 0 1 0 11H11"/>',
  leave: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/>',
  back: '<path d="m15 18-6-6 6-6"/>',
  next: '<path d="m9 18 6-6-6-6"/>',
  pin: '<path d="M12 17v5"/><path d="M9 10.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24V16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V7a1 1 0 0 1 1-1 2 2 0 0 0 0-4H8a2 2 0 0 0 0 4 1 1 0 0 1 1 1z"/>',
}
const draw = (name) =>
  `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name] ?? ''}</svg>`

const WORDS = {
  open: 'Rotur apps',
  openAs: 'Account menu for {user}',
  profile: 'Rotur profile',
  apps: 'Apps',
  all: 'All apps',
  back: 'Back',
  pin: 'Pin {app}',
  full: 'You can pin 8 apps',
  account: 'Rotur account',
  signOut: 'Sign out',
}

/* The tiles are narrow, so names drop the "rotur" they share. */
const short = (app) => (app.id === 'authenticator' ? 'Auth' : app.name.replace(/^rotur(?=[A-Z])/, ''))
const icon = (app) => `<svg viewBox="10 10 28 28" aria-hidden="true">${app.icon}</svg>`

/* Where a person's page is in each app that has one. */
const PEOPLE = [
  { id: 'rotur', label: 'Rotur profile', href: (name) => `https://rotur.dev/@${name}` },
  { id: 'pounce', label: 'pounce', href: (name) => `https://pounce.rotur.dev/u/${name}` },
  { id: 'forums', label: 'roturForums', href: (name) => `https://forums.rotur.dev/u/${name}` },
  { id: 'fm', label: 'roturFM', href: (name) => `https://fm.rotur.dev/@${name}` },
  { id: 'games', label: 'roturGames', href: (name) => `https://games.rotur.dev/u/${name}` },
  { id: 'mail', label: 'Write to them in roturMail', href: (name) => `https://mail.rotur.dev/?to=${name}` },
]

/* ---------- Pinned and recent apps ----------
 * Ids only, kept in this browser: a cookie on rotur.dev, since that's the one
 * place all the apps can read, and localStorage anywhere else. */

const KEY = 'rotur_apps'
const known = (id) => APPS.some((app) => app.id === id)

function cookieDomain() {
  const host = location.hostname
  if (host === 'rotur.dev' || host.endsWith('.rotur.dev')) return 'rotur.dev'
  if (host.endsWith('.onion')) return host.split('.').slice(-2).join('.')
  return null
}

function readApps() {
  let text = ''
  try {
    text = cookieDomain()
      ? (document.cookie.match(/(?:^|; )rotur_apps=([\w.-]*)/)?.[1] ?? '')
      : (localStorage.getItem(KEY) ?? '')
  } catch {
    // Storage is off: start from nothing.
  }
  const [pinned = '', recent = ''] = text.split('-')
  const ids = (part) => [...new Set(part.split('.'))].filter(known).slice(0, SHOWN)
  return { pinned: ids(pinned), recent: ids(recent) }
}

function writeApps({ pinned, recent }) {
  const text = `${pinned.join('.')}-${recent.slice(0, SHOWN).join('.')}`
  const domain = cookieDomain()
  try {
    if (domain) {
      const secure = location.protocol === 'https:' ? '; Secure' : ''
      document.cookie = `${KEY}=${text}; Domain=${domain}; Path=/; Max-Age=31536000; SameSite=Lax${secure}`
    } else localStorage.setItem(KEY, text)
  } catch {
    // Storage is off: nothing is remembered.
  }
}

function used(id) {
  if (!known(id)) return
  const saved = readApps()
  if (saved.recent[0] === id) return
  writeApps({ ...saved, recent: [id, ...saved.recent.filter((other) => other !== id)] })
}

/* Pinned ones first, then the last ones opened, then the rest to fill two rows. */
function appsToShow(current) {
  const { pinned, recent } = readApps()
  const rest = [...recent, ...APPS.map((app) => app.id)].filter((id) => id !== current)
  return [...new Set([...pinned, ...rest])].slice(0, SHOWN).map((id) => APPS.find((app) => app.id === id))
}

const make = (tag, className, props = {}) => Object.assign(document.createElement(tag), { className, ...props })

/** A link, opening in a new tab when it leaves this app. */
function link(href, className) {
  const a = make('a', className, { href })
  if (a.origin !== location.origin) Object.assign(a, { target: '_blank', rel: 'noopener' })
  return a
}

function tile(app, current) {
  const a = link(app.href, 'r-account__app')
  a.style.setProperty('--c', app.colour)
  a.innerHTML = `<span class="r-account__tile">${icon(app)}</span><span class="r-account__app-name">${short(app)}</span>`
  if (app.id === current) a.setAttribute('aria-current', 'true')
  a.addEventListener('click', () => used(app.id))
  return a
}

let count = 0

class RoturAccount extends HTMLElement {
  static observedAttributes = ['user', 'avatar']
  #items = []
  #signOut = null
  #words = WORDS
  #drawn = null
  /* The items the open menu was drawn with. */
  #shown = null

  connectedCallback() {
    // Properties set before the element was defined.
    for (const name of ['items', 'signOut', 'words']) {
      if (!Object.hasOwn(this, name)) continue
      const value = this[name]
      delete this[name]
      this[name] = value
    }
    used(this.getAttribute('app'))
    if (!this.#drawn) this.#build()
    this.#face()
  }
  disconnectedCallback() {
    this.release?.()
  }
  attributeChangedCallback() {
    if (this.#drawn) this.#face()
  }

  get items() { return this.#items }
  set items(value) {
    this.#items = value ?? []
    // Items that arrive while the menu is open, such as other accounts, join it.
    const shown = JSON.stringify(this.#items)
    if (this.#shown !== null && shown !== this.#shown) this.#menu()
  }
  get signOut() { return this.#signOut }
  set signOut(value) { this.#signOut = value ?? null }
  get words() { return this.#words }
  set words(value) {
    this.#words = { ...WORDS, ...value }
    if (this.#drawn) this.#face()
  }

  #say(key, values = {}) {
    return this.#words[key].replace(/\{(\w+)\}/g, (_, name) => values[name] ?? '')
  }

  #picture(user) {
    const img = make('img', 'r-account__picture', { alt: '', draggable: false })
    img.addEventListener('error', () => { img.style.visibility = 'hidden' })
    img.src = this.getAttribute('avatar') || `https://avatars.rotur.dev/${encodeURIComponent(user)}`
    return img
  }

  /* The button: your picture, or a plain figure when nobody's signed in. */
  #face() {
    const { button, panel } = this.#drawn
    const user = this.getAttribute('user')
    const face = `${user ?? ''}\n${this.getAttribute('avatar') ?? ''}`
    const label = user ? this.#say('openAs', { user }) : this.#say('open')
    button.setAttribute('aria-label', label)
    button.title = user || label
    panel.setAttribute('aria-label', label)
    if (this.#drawn.face === face) return
    this.#drawn.face = face
    if (user) button.replaceChildren(this.#picture(user))
    else button.innerHTML = draw('user')
    if (panel.matches?.(':popover-open')) panel.hidePopover()
  }

  #build() {
    const button = make('button', 'r-account__button', { type: 'button' })
    const panel = make('div', 'r-account', { id: `rotur-account-${++count}` })
    panel.setAttribute('role', 'dialog')
    this.replaceChildren(button, panel)
    this.#drawn = { button, panel }

    // Browsers without popovers get the page on rotur.dev instead.
    if (!('popover' in HTMLElement.prototype)) {
      panel.remove()
      button.addEventListener('click', () => window.open(this.getAttribute('user') ? 'https://rotur.dev/account' : 'https://rotur.dev/apps', '_blank', 'noopener'))
      return
    }
    panel.popover = 'auto'
    button.setAttribute('aria-expanded', 'false')
    button.setAttribute('aria-controls', panel.id)
    // Set as the popover's own button, so a press while it's open closes it
    // rather than closing and opening it again.
    button.popoverTargetElement = panel

    const place = () => {
      const box = button.getBoundingClientRect()
      const width = panel.offsetWidth
      const wide = document.documentElement.clientWidth
      const left = Math.max(12, Math.min(box.right - width, wide - width - 12))
      // Under the button, or above it when it sits low on the page.
      const below = innerHeight - box.bottom - 20
      const above = box.top - 20
      const under = below >= Math.min(panel.scrollHeight, above)
      panel.style.setProperty('--left', `${left}px`)
      panel.style.setProperty('--top', under ? `${box.bottom + 8}px` : 'auto')
      panel.style.setProperty('--bottom', under ? 'auto' : `${innerHeight - box.top + 8}px`)
      panel.style.setProperty('--room', `${under ? below : above}px`)
      panel.style.setProperty('--from', `${box.left + box.width / 2 - left}px ${under ? '0' : '100%'}`)
    }

    // Caught before the app underneath, which may have shortcuts on the same keys, and wherever
    // the focus is: Safari doesn't focus a button that's clicked. Escape and Enter still do
    // what the browser does with them.
    const keys = (event) => {
      if (event.ctrlKey || event.metaKey || event.altKey) return
      // A control of the app's own, such as its colours, has its own keys.
      if (event.key !== 'Escape' && event.target.closest?.('.r-account__control')) return
      event.stopPropagation()
      const stops = [...panel.querySelectorAll('a, button')].filter((stop) => !stop.closest('.r-account__control'))
      const at = stops.indexOf(document.activeElement)
      const grid = document.activeElement?.closest?.('.r-account__grid')
      const step = { ArrowDown: 1, ArrowUp: -1, ArrowRight: grid && 1, ArrowLeft: grid && -1 }[event.key]
      let next
      if (step) {
        next = at < 0 ? 0 : at + step
        // Up and down in the tiles go by rows.
        if (grid && event.key.match(/Up|Down/)) {
          const tiles = [...grid.children]
          const to = tiles.indexOf(document.activeElement) + step * COLUMNS
          next = stops.indexOf(tiles[to] ?? tiles[step > 0 ? tiles.length - 1 : 0]) + (tiles[to] ? 0 : step)
        }
        next = (next + stops.length) % stops.length
      } else if (event.key === 'Home') next = 0
      else if (event.key === 'End') next = stops.length - 1
      else return
      event.preventDefault()
      stops[next]?.focus()
    }
    this.release = () => {
      removeEventListener('resize', place)
      removeEventListener('keydown', keys, true)
      button.setAttribute('aria-expanded', 'false')
    }
    panel.addEventListener('beforetoggle', (event) => {
      if (event.newState === 'open') this.#menu()
    })
    panel.addEventListener('toggle', (event) => {
      const open = event.newState === 'open'
      this.release()
      button.setAttribute('aria-expanded', String(open))
      if (!open) {
        this.#shown = null
        return
      }
      place()
      addEventListener('resize', place)
      addEventListener('keydown', keys, true)
    })
    // Tabbing out of it closes it, or it would go on taking the page's keys. A press in
    // Safari doesn't move the focus to a button, so there's no element to compare then.
    panel.addEventListener('focusout', (event) => {
      if (event.relatedTarget && !this.contains(event.relatedTarget)) panel.hidePopover()
    })
    panel.addEventListener('click', (event) => {
      if (event.target.closest('a')) panel.hidePopover()
    })
  }

  #row(item) {
    const row = item.href ? link(item.href, 'r-account__item') : make('button', 'r-account__item', { type: 'button' })
    if (item.newTab) Object.assign(row, { target: '_blank', rel: 'noopener' })
    if (item.danger) row.classList.add('r-account__item--danger')
    if (item.current) row.setAttribute('aria-current', 'page')
    if (item.avatar) row.append(make('img', 'r-account__small', { src: item.avatar, alt: '' }))
    else if (item.icon) row.innerHTML = draw(item.icon)
    row.append(make('span', 'r-account__label', { textContent: item.label }))
    if (item.note) row.append(make('span', 'r-account__note', { textContent: item.note }))
    if (item.count) row.append(make('span', 'r-account__count', { textContent: item.count > 99 ? '99+' : item.count }))
    row.addEventListener('click', (event) => {
      if (!item.href) this.#drawn.panel.hidePopover()
      item.action?.(event)
    })
    return row
  }

  /* The menu as it opens. */
  #menu() {
    const { panel } = this.#drawn
    const user = this.getAttribute('user')
    const current = this.getAttribute('app')
    const line = () => make('div', 'r-account__line')
    const parts = []

    if (user) {
      const who = link(`https://rotur.dev/@${encodeURIComponent(user)}`, 'r-account__who')
      who.title = this.#say('profile')
      const text = make('span', 'r-account__name')
      text.append(make('strong', '', { textContent: user }))
      const note = this.getAttribute('note')
      if (note) text.append(make('span', '', { textContent: note }))
      who.append(this.#picture(user), text)
      parts.push(who)
    }
    for (const item of this.#items) {
      if (!item) continue
      if (item === '-') parts.push(line())
      else if (item.control) {
        const row = make('div', 'r-account__control')
        row.append(make('span', '', { textContent: item.label }), item.control())
        parts.push(row)
      } else parts.push(this.#row(item))
    }
    if (parts.length) parts.push(line())

    const head = make('div', 'r-account__apps-head')
    const all = make('button', 'r-account__all', { type: 'button', innerHTML: draw('next') })
    all.prepend(this.#say('all'))
    all.addEventListener('click', () => this.#allApps())
    head.append(make('span', '', { textContent: this.#say('apps') }), all)
    const grid = make('div', 'r-account__grid')
    grid.append(...appsToShow(current).map((app) => tile(app, current)))
    parts.push(head, grid, line())

    parts.push(this.#row({ label: this.#say('account'), icon: 'user', href: 'https://rotur.dev/account' }))
    if (user && this.#signOut) parts.push(this.#row({ label: this.#say('signOut'), icon: 'leave', action: () => this.#signOut() }))
    const text = document.activeElement && panel.contains(document.activeElement) ? document.activeElement.textContent : null
    const from = panel.scrollTop
    panel.replaceChildren(...parts)
    panel.scrollTop = this.#shown === null ? 0 : from
    if (text !== null) [...panel.querySelectorAll('a, button')].find((stop) => stop.textContent === text)?.focus()
    this.#shown = JSON.stringify(this.#items)
  }

  /* Every app, each with a pin that keeps it in the menu. */
  #allApps() {
    const { panel } = this.#drawn
    const current = this.getAttribute('app')
    const back = make('button', 'r-account__item r-account__back', { type: 'button', innerHTML: draw('back') })
    back.append(make('span', 'r-account__label', { textContent: this.#say('all') }))
    back.setAttribute('aria-label', this.#say('back'))
    const note = make('p', 'r-account__full')
    note.setAttribute('role', 'status')
    const list = make('div', 'r-account__list')
    list.append(
      ...APPS.map((app) => {
        const row = make('div', 'r-account__listed')
        const open = tile(app, current)
        open.lastChild.textContent = app.name
        const pin = make('button', 'r-account__pin', { type: 'button', innerHTML: draw('pin') })
        const name = this.#say('pin', { app: app.name })
        pin.setAttribute('aria-label', name)
        pin.title = name
        pin.setAttribute('aria-pressed', String(readApps().pinned.includes(app.id)))
        pin.addEventListener('click', () => {
          const saved = readApps()
          const on = !saved.pinned.includes(app.id)
          const pinned = on ? [...saved.pinned, app.id] : saved.pinned.filter((id) => id !== app.id)
          note.textContent = pinned.length > SHOWN ? this.#say('full') : ''
          if (pinned.length > SHOWN) return
          writeApps({ ...saved, pinned })
          pin.setAttribute('aria-pressed', String(on))
        })
        row.append(open, pin)
        return row
      }),
    )
    back.addEventListener('click', () => {
      this.#menu()
      panel.querySelector('.r-account__all').focus()
    })
    const top = make('div', 'r-account__top')
    top.append(back, note)
    this.#shown = null
    panel.replaceChildren(top, list)
    panel.scrollTop = 0
    back.focus()
  }
}

class RoturElsewhere extends HTMLElement {
  static observedAttributes = ['user', 'app']
  connectedCallback() {
    this.draw()
  }
  attributeChangedCallback() {
    if (this.isConnected) this.draw()
  }
  draw() {
    const user = this.getAttribute('user')
    if (!user) return this.replaceChildren()
    const here = this.getAttribute('app')
    const name = encodeURIComponent(user)
    this.classList.add('r-elsewhere')
    this.setAttribute('role', 'group')
    this.setAttribute('aria-label', `${user} on other Rotur apps`)
    this.innerHTML = PEOPLE.filter((place) => place.id !== here)
      .map(({ id, label, href }) => {
        const app = APPS.find((entry) => entry.id === id)
        return `<a href="${href(name)}" target="_blank" rel="noopener" title="${label}" aria-label="${label}"${app ? ` data-c="${app.colour}"` : ''}>${app ? icon(app) : MARK}</a>`
      })
      .join('')
    for (const link of this.children) if (link.dataset.c) link.style.setProperty('--c', link.dataset.c)
  }
}

if (!customElements.get('rotur-account')) {
  customElements.define('rotur-account', RoturAccount)
  customElements.define('rotur-elsewhere', RoturElsewhere)

  document.addEventListener('pointerdown', (event) => {
    const drawing = event.target.closest?.('.r-motif')?.firstElementChild
    if (!drawing || matchMedia('(prefers-reduced-motion: reduce)').matches) return
    // Added to the drawing's own transform, so a tilted one stays tilted.
    drawing.animate(
      [{ scale: '1' }, { scale: '1.08 0.88', offset: 0.2 }, { scale: '0.95 1.08', translate: '0 -5%', offset: 0.5 }, { scale: '1.02 0.98', offset: 0.8 }, { scale: '1' }],
      { duration: 480, easing: 'ease-out' },
    )
  })
}
