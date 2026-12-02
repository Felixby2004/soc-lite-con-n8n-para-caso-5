import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import ts from 'typescript';

async function moduleUrl(url) {
  const source = await readFile(url, 'utf8');
  const { outputText } = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2020 } });
  let code = outputText;
  for (const [, dependency] of outputText.matchAll(/from ['"](\.\.?\/[^'"]+)['"]/g)) {
    code = code.replace(dependency, await moduleUrl(new URL(dependency + '.ts', url)));
  }
  return `data:text/javascript;base64,${Buffer.from(code).toString('base64')}`;
}
const sourceModule = async path => import(await moduleUrl(new URL(path, import.meta.url)));
const theme = await sourceModule('../src/utils/theme.ts');
const evidence = await sourceModule('../src/utils/modelEvidence.ts');

test('Los porcentajes responden al idioma activo sin recargar', () => {
  try {
    globalThis.document = { documentElement: { lang: 'en' } };
    assert.equal(evidence.formatPercent(0.745), new Intl.NumberFormat('en-US', { style: 'percent', maximumFractionDigits: 1 }).format(.745));
    document.documentElement.lang = 'es';
    assert.equal(evidence.formatPercent(0.745), new Intl.NumberFormat('es-PE', { style: 'percent', maximumFractionDigits: 1 }).format(.745));
  } finally { delete globalThis.document; }
});

test('Primera visita respeta el tema del sistema', () => {
  assert.equal(theme.resolveTheme(null, true), 'dark');
  assert.equal(theme.resolveTheme(null, false), 'light');
  assert.equal(theme.resolveTheme('valor no válido', true), 'dark');
});
test('Una preferencia explícita prevalece al sistema', () => {
  assert.equal(theme.resolveTheme('light', true), 'light');
  assert.equal(theme.resolveTheme('dark', false), 'dark');
});
test('Tema inicial y preferencia persistida usan almacenamiento real disponible', () => {
  let saved = null;
  globalThis.window = { localStorage: { getItem: () => saved, setItem: (_key, value) => { saved = value; } }, matchMedia: () => ({ matches: true }) };
  assert.equal(theme.initialTheme(), 'dark');
  theme.persistTheme('light');
  assert.equal(saved, 'light');
  assert.equal(theme.initialTheme(), 'light');
  delete globalThis.window;
});
test('Almacenamiento bloqueado no rompe el selector de tema', () => {
  globalThis.window = { localStorage: { getItem: () => { throw new Error('Bloqueado'); }, setItem: () => { throw new Error('Bloqueado'); } }, matchMedia: () => ({ matches: false }) };
  assert.equal(theme.initialTheme(), 'light');
  assert.doesNotThrow(() => theme.persistTheme('dark'));
  delete globalThis.window;
});
test('Métricas ausentes, indefinidas o no finitas nunca se inventan', () => {
  for (const value of [null, undefined, NaN, Infinity]) assert.equal(evidence.formatPercent(value), 'Sin base');
  assert.match(evidence.formatPercent(0), /0/);
  assert.match(evidence.formatPercent(1), /100/);
});
test('FPR usa denominador real y conserva el cero de la API', () => {
  assert.equal(evidence.falsePositiveRate({ confusion: { false_positive: 2, true_negative: 8 } }), .2);
  assert.equal(evidence.falsePositiveRate({ confusion: { false_positive: 0, true_negative: 0 } }), null);
  assert.equal(evidence.falsePositiveRate({ false_positive_rate: 0, confusion: { false_positive: 2, true_negative: 8 } }), 0);
});
test('Filtros de ejecuciones combinan modelo, origen y estado sin mezclar evidencia', () => {
  const runs = [
    { id: 1, status: 'completed', configuration: { algorithm: 'logistic', scope: 'demo' } },
    { id: 2, status: 'failed', configuration: { algorithm: 'forest', scope: 'operation' } },
    { id: 3, status: 'completed', configuration: { algorithm: 'forest', scope: 'demo' } },
  ];
  assert.deepEqual(evidence.filterRuns(runs, { algorithm: 'forest', scope: 'demo', status: 'completed' }).map((run) => run.id), [3]);
  assert.equal(evidence.filterRuns(runs, { algorithm: '', scope: '', status: '' }).length, 3);
  assert.deepEqual(evidence.filterRuns(runs, { algorithm: 'tree', scope: '', status: '' }), []);
});
