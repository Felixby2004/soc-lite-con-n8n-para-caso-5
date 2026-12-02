import { setLanguage, useLanguage, type Language } from '@/i18n/language';

export function LanguageSelector(): JSX.Element {
  const language = useLanguage();
  const label = language === 'es' ? 'Idioma' : 'Language';
  return (
    <select className="rounded-lg border border-slate-800 bg-slate-900 px-1 py-2 text-xs text-slate-200 sm:px-2"
      aria-label={label} title={label} value={language}
      onChange={event => setLanguage(event.target.value as Language)}>
      <option value="es" lang="es">Español</option>
      <option value="en" lang="en">English</option>
    </select>
  );
}
