import { useSyncExternalStore } from 'react';
import english from './en.json';

export type Language = 'es' | 'en';
const catalog: Readonly<Record<string, string>> = english;
const listeners = new Set<() => void>();
const getLanguage = (): Language => document.documentElement.lang === 'en' ? 'en' : 'es';
function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

export function useLanguage(): Language {
  return useSyncExternalStore(subscribe, getLanguage);
}

export function setLanguage(language: Language): void {
  document.documentElement.lang = language;
  document.title = language === 'en' ? 'Cyber Soft · Security Operations Center' : 'Cyber Soft · Centro de Operaciones de Seguridad';
  try { localStorage.setItem('soclite-language', language); } catch { /* Keep the choice for this session. */ }
  listeners.forEach(listener => listener());
}

// Match the application's own parametrized messages. Substitutions are literal
// strings, including IDs, counts and source names supplied by the API.
const templates = Object.entries(catalog)
  .filter(([key]) => /\{\d+\}/.test(key))
  .map(([key, translation]) => ({
    parts: key.split(/\{\d+\}/), slots: Array.from(key.matchAll(/\{(\d+)\}/g), m => Number(m[1])), translation,
  }))
  .sort((a, b) => b.parts.join('').length - a.parts.join('').length);

function lookup(text: string): string | undefined {
  return Object.prototype.hasOwnProperty.call(catalog, text) ? catalog[text] : undefined;
}

function translate(text: string): string {
  const key = text.trim().replace(/\s+/g, ' ');
  if (!key || key.length > 2000) return text;
  let result = lookup(key);
  if (result === undefined) {
    for (const { parts, slots, translation } of templates) {
      if (!key.startsWith(parts[0]) || !key.endsWith(parts[parts.length - 1])) continue;
      const values: string[] = [];
      let cursor = parts[0].length;
      for (let i = 1; i < parts.length; i++) {
        const end = i === parts.length - 1 ? key.length - parts[i].length : key.indexOf(parts[i], cursor);
        if (end <= cursor) break;
        const value = key.slice(cursor, end);
        values[slots[i - 1]] = lookup(value) ?? value;
        cursor = end + parts[i].length;
      }
      if (cursor !== key.length || !slots.every(slot => values[slot] !== undefined)) continue;
      result = translation.replace(/\{(\d+)\}/g, (_, slot: string) => values[Number(slot)]);
      break;
    }
  }
  return result === undefined ? text : text.replace(/\S[\s\S]*\S|\S/, () => result!);
}

/** Localize presentation strings and pass numbers, React nodes and null through. */
export function t<T>(value: T): T {
  return typeof value === 'string' && getLanguage() === 'en' ? translate(value) as T : value;
}
