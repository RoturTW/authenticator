// What ties the apps together, as two elements any page can use:
//
//   <rotur-apps app="drive"></rotur-apps>
//     A button for the top bar that opens every Rotur app. `app` is the id of
//     the app it's in (see catalogue.js); leave it out for one that isn't listed.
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

let count = 0

class RoturApps extends HTMLElement {
  connectedCallback() {
    if (this.firstChild) return
    const id = `rotur-apps-${++count}`
    const current = this.getAttribute('app')
    this.innerHTML =
      `<button type="button" class="r-icon-btn r-apps__button" aria-label="Rotur apps" title="Rotur apps">${MARK}</button>` +
      `<nav class="r-apps" id="${id}" popover aria-label="Rotur apps"><div class="r-apps__grid">` +
      APPS.map(
        (app, i) =>
          `<a class="r-apps__app" href="${app.href}" data-i="${i}"` +
          (app.id === current ? ' aria-current="true"' : ' target="_blank" rel="noopener"') +
          `><span class="r-apps__tile">${icon(app)}</span><span class="r-apps__name">${short(app)}</span></a>`,
      ).join('') +
      '</div><div class="r-apps__foot"><a href="https://rotur.dev/account" target="_blank" rel="noopener">Your account</a>' +
      '<a href="https://rotur.dev/apps" target="_blank" rel="noopener">About the apps</a></div></nav>'

    const [button, panel] = this.children
    const links = [...panel.querySelectorAll('.r-apps__app')]
    links.forEach((link, i) => {
      link.style.setProperty('--c', APPS[i].colour)
      link.style.setProperty('--i', String(i))
    })

    // Browsers without popovers get the list on rotur.dev instead.
    if (!('popover' in HTMLElement.prototype)) {
      panel.remove()
      button.addEventListener('click', () => window.open('https://rotur.dev/apps', '_blank', 'noopener'))
      return
    }

    button.setAttribute('aria-expanded', 'false')
    button.setAttribute('aria-controls', id)
    // Set as the popover's own button, so a press while it's open closes it
    // rather than closing and opening it again.
    button.popoverTargetElement = panel

    const place = () => {
      const box = button.getBoundingClientRect()
      const width = panel.offsetWidth
      const left = Math.max(12, Math.min(box.left + box.width / 2 - width / 2, document.documentElement.clientWidth - width - 12))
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
      event.stopPropagation()
      const at = links.indexOf(document.activeElement)
      const step = { ArrowRight: 1, ArrowLeft: -1, ArrowDown: COLUMNS, ArrowUp: -COLUMNS }[event.key]
      let next
      if (step) next = at < 0 ? 0 : at + step
      else if (event.key === 'Home') next = 0
      else if (event.key === 'End') next = links.length - 1
      else if (/^[a-z]$/i.test(event.key)) {
        // A letter goes to the next app that starts with it.
        const from = at + 1
        next = [...links.keys()]
          .map((i) => (i + from) % links.length)
          .find((i) => links[i].textContent.toLowerCase().startsWith(event.key.toLowerCase()))
      } else return
      event.preventDefault()
      links[next]?.focus()
    }
    this.release = () => {
      removeEventListener('resize', place)
      removeEventListener('keydown', keys, true)
      button.setAttribute('aria-expanded', 'false')
    }
    panel.addEventListener('toggle', (event) => {
      const open = event.newState === 'open'
      this.release()
      button.setAttribute('aria-expanded', String(open))
      if (!open) return
      place()
      addEventListener('resize', place)
      addEventListener('keydown', keys, true)
    })
    panel.addEventListener('click', (event) => {
      if (event.target.closest('a')) panel.hidePopover()
    })
  }

  disconnectedCallback() {
    this.release?.()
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

if (!customElements.get('rotur-apps')) {
  customElements.define('rotur-apps', RoturApps)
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
