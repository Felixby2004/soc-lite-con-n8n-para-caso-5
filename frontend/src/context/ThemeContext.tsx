import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';
import { initialTheme, persistTheme, type Theme } from '@/utils/theme';

const ThemeContext = createContext<{ theme: Theme; setTheme: (theme: Theme) => void } | null>(null);

export function ThemeProvider({ children }: { children: ReactNode }): JSX.Element {
  const [theme, setThemeState] = useState<Theme>(initialTheme);
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    document.documentElement.classList.toggle('dark', theme === 'dark');
    document.documentElement.style.colorScheme = theme;
  }, [theme]);
  useEffect(() => {
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    const followSystem = (): void => {
      try { if (localStorage.getItem('soclite-theme')) return; } catch { /* La preferencia permanece en memoria. */ }
      setThemeState(media.matches ? 'dark' : 'light');
    };
    media.addEventListener('change', followSystem);
    return () => media.removeEventListener('change', followSystem);
  }, []);
  return <ThemeContext.Provider value={{ theme, setTheme: (value) => { persistTheme(value); setThemeState(value); } }}>{children}</ThemeContext.Provider>;
}

export function useTheme(): { theme: Theme; setTheme: (theme: Theme) => void } {
  const context = useContext(ThemeContext);
  if (!context) throw new Error('ThemeProvider no está disponible');
  return context;
}
