import { Moon, Sun } from 'lucide-react';
import { useTheme } from '@/context/ThemeContext';

export function ThemeSelector(): JSX.Element {
  const { theme, setTheme } = useTheme();
  return (
    <div className="theme-selector" role="group" aria-label="Tema de la interfaz">
      <button type="button" aria-pressed={theme === 'light'} onClick={() => setTheme('light')}><Sun size={14} aria-hidden="true" /><span>Claro</span></button>
      <button type="button" aria-pressed={theme === 'dark'} onClick={() => setTheme('dark')}><Moon size={14} aria-hidden="true" /><span>Oscuro</span></button>
    </div>
  );
}
