import { locale } from '../i18n/locale';
import type { ModelMetrics, RunSummary } from '../api/accessModels';

const percent = () => new Intl.NumberFormat(locale('es-PE'), { style: 'percent', maximumFractionDigits: 1 });
export function formatPercent(value: number | null | undefined): string {
  return value == null || !Number.isFinite(value) ? 'Sin base' : percent().format(value);
}

export function falsePositiveRate(metrics: ModelMetrics): number | null {
  const { false_positive, true_negative } = metrics.confusion;
  return metrics.false_positive_rate ?? (false_positive + true_negative ? false_positive / (false_positive + true_negative) : null);
}

export function filterRuns(runs: RunSummary[], filters: { algorithm: string; scope: string; status: string }): RunSummary[] {
  return runs.filter((run) => (!filters.algorithm || run.configuration.algorithm === filters.algorithm)
    && (!filters.scope || run.configuration.scope === filters.scope)
    && (!filters.status || run.status === filters.status));
}
