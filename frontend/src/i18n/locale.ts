/** Preserve each view's Spanish regional conventions when switching back. */
export function locale(spanish = 'es-CL'): string {
  return typeof document !== 'undefined' && document.documentElement.lang === 'en' ? 'en-US' : spanish;
}
