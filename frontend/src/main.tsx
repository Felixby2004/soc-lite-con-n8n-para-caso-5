/**
 * Cyber Soft · Punto de entrada de la SPA.
 * Monta React 18 en modo estricto con los proveedores globales:
 * Router → QueryClientProvider → AuthProvider → ToastProvider.
 */
import React from 'react';
import ReactDOM from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import { QueryClientProvider } from '@tanstack/react-query';
import App from './App';
import { queryClient } from '@/api/queryClient';
import { AuthProvider } from '@/context/AuthContext';
import { ToastProvider } from '@/components/Toast';
import { ErrorBoundary } from '@/components/States';
import { ThemeProvider } from '@/context/ThemeContext';
import { initialTheme } from '@/utils/theme';
import './index.css';

document.documentElement.dataset.theme = initialTheme();

const container = document.getElementById('root');
if (!container) {
  throw new Error('No se encontró el contenedor #root en index.html');
}

ReactDOM.createRoot(container).render(
  <React.StrictMode>
    <ThemeProvider>
    <ErrorBoundary>
      <BrowserRouter>
        <QueryClientProvider client={queryClient}>
          <AuthProvider>
            <ToastProvider>
              <App />
            </ToastProvider>
          </AuthProvider>
        </QueryClientProvider>
      </BrowserRouter>
    </ErrorBoundary>
    </ThemeProvider>
  </React.StrictMode>,
);
