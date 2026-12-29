interface ImportMetaEnv {
  readonly VITE_BASE_URL: string;
  readonly VITE_API_URL_PREFIX: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
