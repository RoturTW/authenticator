interface RoturAppsAttributes {
  /** The id of the app this is in, from catalogue.js. */
  app?: string
  class?: string
}

export interface AccountItem {
  label: string
  /** One of the names in ICONS, in apps.js. */
  icon?: string
  /** A picture in place of the icon. */
  avatar?: string
  href?: string
  /** Links out of the app always open in a new tab. */
  newTab?: boolean
  action?: (event: MouseEvent) => void
  note?: string
  count?: number
  danger?: boolean
  current?: boolean
  /** Makes a control to show beside the label, such as a colour picker. */
  control?: () => HTMLElement
}

export interface RoturAccountAttributes extends RoturAppsAttributes {
  /** Who's signed in. */
  user?: string
  avatar?: string
  /** A line under the name. */
  note?: string
  items?: (AccountItem | '-' | false | null | undefined)[]
  signOut?: () => void
  onPointerEnter?: () => void
  onFocusCapture?: () => void
  words?: Partial<Record<'open' | 'openAs' | 'profile' | 'apps' | 'all' | 'back' | 'pin' | 'full' | 'account' | 'signOut', string>>
}

declare module 'preact' {
  namespace JSX {
    interface IntrinsicElements {
      'rotur-account': RoturAccountAttributes
      'rotur-elsewhere': RoturAppsAttributes & { user: string }
    }
  }
}
