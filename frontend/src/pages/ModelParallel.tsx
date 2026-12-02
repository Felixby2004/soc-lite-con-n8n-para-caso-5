import { t, useLanguage } from '@/i18n/language';
import type { ModelTrial } from '@/api/accessModels';

export function ModelParallel({ trials }: { trials: ModelTrial[] }): JSX.Element {
  useLanguage();
  const rows = trials.filter((trial) => trial.state === 'COMPLETE' && trial.value != null && Number.isFinite(trial.value));
  const keys = Object.keys(rows[0]?.params ?? {}).filter((key) => rows.every((trial) => typeof trial.params[key] === 'number' && Number.isFinite(trial.params[key])));
  if (rows.length < 10 || keys.length < 2) return <p className="text-xs text-slate-400">{t("Coordenadas paralelas: se requieren al menos 10 ensayos completados de esta misma búsqueda y dos parámetros numéricos comparables. Disponibles: ")}{rows.length}{t(" ensayos, ")}{keys.length}{t(" parámetros.")}</p>;
  const axes = [...keys, 'AP interna'];
  const value = (trial: ModelTrial, key: string): number => key === 'AP interna' ? trial.value! : Number(trial.params[key]);
  const limits = axes.map((key) => ({ min: Math.min(...rows.map((trial) => value(trial, key))), max: Math.max(...rows.map((trial) => value(trial, key))) }));
  const x = (index: number): number => 70 + index * 620 / (axes.length - 1);
  const y = (trial: ModelTrial, index: number): number => { const range = limits[index]; return range.max === range.min ? 115 : 185 - (value(trial, axes[index]) - range.min) / (range.max - range.min) * 140; };
  return <details className="rounded-lg border border-slate-800 p-3 text-xs text-slate-400"><summary className="cursor-pointer font-semibold text-slate-200">{t("Coordenadas paralelas · ")}{rows.length}{t(" ensayos comparables")}</summary><p className="mt-2">{t("Sólo ensayos completados de la búsqueda seleccionada; cada línea es un ensayo. Ejes numéricos normalizados al rango observado. Los valores originales y las categorías están en la tabla de ensayos.")}</p><div className="mt-2 overflow-x-auto"><svg viewBox="0 0 760 245" className="min-w-[620px]" role="img" aria-label={t("Relación entre hiperparámetros numéricos y AP interna de ensayos completados de una misma búsqueda")}><g stroke="var(--chart-grid)">{axes.map((key, index) => <line key={key} x1={x(index)} x2={x(index)} y1={45} y2={185} />)}</g>{rows.map((trial) => <polyline key={trial.number} points={axes.map((_key, index) => `${x(index)},${y(trial, index)}`).join(' ')} stroke="var(--chart-accent)" strokeOpacity={.4} strokeWidth={1.5} fill="none"><title>{t("Ensayo ")}{t(trial.number)}{t(" · AP ")}{t(trial.value)}</title></polyline>)}<g fill="var(--chart-text)" fontSize={10} textAnchor="middle">{axes.map((key, index) => <g key={key}><text x={x(index)} y={index % 2 ? 234 : 218}>{t(key)}</text><text x={x(index)} y={32}>{t(Number(limits[index].max.toPrecision(3)))}</text><text x={x(index)} y={200}>{t(Number(limits[index].min.toPrecision(3)))}</text></g>)}</g></svg></div></details>;
}
