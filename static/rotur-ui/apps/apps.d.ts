export {}

interface RoturAppsAttributes {
  /** The id of the app this is in, from catalogue.js. */
  app?: string
  class?: string
}

declare module 'preact' {
  namespace JSX {
    interface IntrinsicElements {
      'rotur-apps': RoturAppsAttributes
      'rotur-elsewhere': RoturAppsAttributes & { user: string }
    }
  }
}
