export type Theme = 'light' | 'dark';

export function resolveTheme(saved: string | null, prefersDark: boolean): Theme {
  return saved === 'light' || saved === 'dark' ? saved : prefersDark ? 'dark' : 'light';
}

export function initialTheme(): Theme {
  let saved: string | null = null;
  try { saved = window.localStorage.getItem('soclite-theme'); } catch { /* Almacenamiento deshabilitado. */ }
  return resolveTheme(saved, window.matchMedia('(prefers-color-scheme: dark)').matches);
}

export function persistTheme(theme: Theme): void {
  try { window.localStorage.setItem('soclite-theme', theme); } catch { /* El selector sigue funcionando en memoria. */ }
}
