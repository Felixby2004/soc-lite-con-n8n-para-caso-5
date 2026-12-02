import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import { initialTheme, persistTheme, type Theme } from '@/utils/theme';

const ThemeContext = createContext<{ theme: Theme; setTheme: (theme: Theme) => void } | null>(null);

export function ThemeProvider({ children }: { children: ReactNode }): JSX.Element {
  const [theme, setThemeState] = useState<Theme>(initialTheme);
  const selected = useRef(false);
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    document.documentElement.classList.toggle('dark', theme === 'dark');
    document.documentElement.style.colorScheme = theme;
    document.querySelector('meta[name="theme-color"]')?.setAttribute('content', theme === 'dark' ? '#0a101c' : '#f1f5f9');
  }, [theme]);
  useEffect(() => {
    const media = window.matchMedia('(prefers-color-scheme: dark)');
    const followSystem = (): void => {
      if (!selected.current) setThemeState(initialTheme());
    };
    media.addEventListener('change', followSystem);
    return () => media.removeEventListener('change', followSystem);
  }, []);
  const setTheme = (value: Theme): void => {
    selected.current = true;
    persistTheme(value);
    setThemeState(value);
  };
  return <ThemeContext.Provider value={{ theme, setTheme }}>{children}</ThemeContext.Provider>;
}

export function useTheme(): { theme: Theme; setTheme: (theme: Theme) => void } {
  const context = useContext(ThemeContext);
  if (!context) throw new Error('ThemeProvider no está disponible');
  return context;
}
