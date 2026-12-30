/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** Where the API is, when it isn't reached through the site's own address. */
  readonly VITE_API_URL?: string;
}
