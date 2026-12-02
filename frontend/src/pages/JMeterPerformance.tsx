import { locale } from '@/i18n/locale';
import { t, useLanguage } from '@/i18n/language';
import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Activity, Database, Download, Gauge } from 'lucide-react';
import { Link } from 'react-router-dom';
import {
  CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from 'recharts';
import { jmeterApi, type JMeterRun, type JMeterStage, type PlanCode } from '@/api/jmeter';
import { chartTooltip } from '@/components/chartTooltip';
import { KpiCard } from '@/components/KpiCard';
import { EmptyState, ErrorState, Loading } from '@/components/States';
import { useToast } from '@/components/Toast';
import { getErrorMessage } from '@/utils/errors';
import { saveBlob } from '@/utils/format';

const planNames = {
  http: 'HTTP · API de Modelos',
  jdbc: 'JDBC · PostgreSQL',
} satisfies Record<PlanCode, string>;

const stageNames: Record<JMeterStage, string> = {
  Baseline: 'Línea base',
  Step1: 'Escalón 1',
  Step2: 'Escalón 2',
};

const requestNames: Record<string, string> = {
  HTTP_ML_dataset: 'Conjunto de demostración',
  HTTP_ML_runs: 'Historial de ejecuciones',
  HTTP_ML_methodology: 'Metodología de modelos',
  JDBC_ML_runs: 'Historial de entrenamientos',
  JDBC_access_period: 'Accesos por fecha',
};

const dateFormat = () => new Intl.DateTimeFormat(locale('es-PE'), {
  dateStyle: 'medium', timeStyle: 'short', timeZone: 'America/Lima',
});

const format = (value: number, digits = 0) => value.toLocaleString(locale('es-ES'), { maximumFractionDigits: digits });
const totalFor = (run: JMeterRun) => run.statistics.find((row) => row.label === 'TOTAL');

function LatencyChart({ runs }: { runs: JMeterRun[] }): JSX.Element {
  useLanguage();
  const points = runs.flatMap((run) => {
    const total = totalFor(run);
    return total ? [{ threads: run.metadata.parameters.threads, p95: total.p95_ms, p99: total.p99_ms }] : [];
  });

  return (
    <div className="h-56 min-w-0" role="img" aria-label={t("Latencias p95 y p99 por cantidad de hilos. Valores disponibles en la tabla.")}>
      <ResponsiveContainer width="100%" height="100%">
        <LineChart data={points} margin={{ top: 9, right: 20, left: -13, bottom: 3 }}>
          <CartesianGrid strokeDasharray="4 4" stroke="var(--chart-grid)" />
          <XAxis dataKey="threads" tickFormatter={(n: number) => t(n === 1 ? '1 hilo' : n + ' hilos')}
            tick={{ fill: 'var(--chart-text)', fontSize: 11 }} />
          <YAxis unit=" ms" tick={{ fill: 'var(--chart-text)', fontSize: 11 }} />
          <Tooltip {...chartTooltip} labelFormatter={(n) => t(n === 1 ? '1 hilo' : n + ' hilos')}
            formatter={(value: number) => format(value) + ' ms'} />
          <Legend wrapperStyle={{ fontSize: 12 }} />
          <Line dataKey="p95" stroke="var(--soc-accent)" strokeWidth={2.5} dot={{ r: 4 }} isAnimationActive={false} />
          <Line dataKey="p99" stroke="#bf7a23" strokeWidth={2.5} strokeDasharray="6 4" dot={{ r: 4 }} isAnimationActive={false} />
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}

export default function JMeterPerformance(): JSX.Element {
  const language = useLanguage();
  const [planCode, setPlanCode] = useState<PlanCode>('http');
  const [runId, setRunId] = useState('');
  const overview = useQuery({ queryKey: ['jmeter', 'overview'], queryFn: jmeterApi.overview });
  const toast = useToast();
  const download = useMutation({
    mutationFn: (load: () => ReturnType<typeof jmeterApi.samples>) => load(),
    onSuccess: ({ blob, filename }) => saveBlob(blob, filename),
    onError: (error) => toast.error('No se pudo descargar el archivo', getErrorMessage(error)),
  });
  const data = overview.data;
  const currentPlan = data?.plans.find((plan) => plan.code === planCode);
  const planRuns = (data?.runs ?? []).filter((run) => run.metadata.target.toLowerCase() === planCode)
    .sort((a, b) => a.metadata.parameters.threads - b.metadata.parameters.threads);
  const run = planRuns.find((item) => item.metadata.run_id === runId) ?? planRuns[0];
  const total = run ? totalFor(run) : undefined;

  return (
    <div className="min-w-0 space-y-5">
      <header className="soc-page-header">
        <div>
          <h1><Gauge aria-hidden="true" />{t(" Rendimiento JMeter")}</h1>
          <p className="mt-2 text-sm text-slate-400">{t("Mediciones archivadas del módulo ")}<Link to="/access" className="soc-link">{t("Monitoreo de accesos")}</Link>{t(". Consulta los resultados y descarga los archivos para abrirlos en Apache JMeter.")}</p>
        </div>
      </header>

      {overview.isPending ? <Loading label={t("Cargando evidencia de JMeter…")} /> : null}
      {overview.isError ? <ErrorState title={t("No se pudo cargar la evidencia")} message={t(getErrorMessage(overview.error))}
        onRetry={() => void overview.refetch()} /> : null}

      {currentPlan ? (
        <>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="soc-tabs" role="group" aria-label={t("Plan de JMeter")}>
              {data?.plans.map((plan) => (
                <button key={plan.code} type="button" className="soc-tab" aria-pressed={planCode === plan.code}
                  onClick={() => { setPlanCode(plan.code); setRunId(''); }}>
                  {t(planNames[plan.code])}
                </button>
              ))}
            </div>
            <button type="button" className="soc-btn-secondary" disabled={download.isPending}
              onClick={() => download.mutate(() => jmeterApi.plan(currentPlan.code, currentPlan.filename))}>
              <Download size={16} aria-hidden="true" />{t(" Descargar plan .jmx")}</button>
          </div>

          <section className="soc-panel min-w-0" aria-labelledby="jmeter-queries">
            <header className="soc-panel-header">
              <div>
                <h2 id="jmeter-queries" className="soc-panel-title flex items-center gap-2">
                  {planCode === 'jdbc' ? <Database size={16} aria-hidden="true" /> : <Activity size={16} aria-hidden="true" />}
                  {t(planCode === 'jdbc' ? 'Consultas SQL del plan JDBC' : 'Solicitudes HTTP del plan')}
                </h2>
                <p className="mt-1 text-sm text-slate-400">
                  {t(planCode === 'jdbc'
                    ? 'Lecturas directas de PostgreSQL para el historial de Modelos y los registros de Eventos y anomalías.'
                    : 'Peticiones de lectura a la API del conjunto de datos, el historial y la metodología de Modelos.')}
                </p>
              </div>
            </header>
            <div className="grid gap-2 p-4">
              {currentPlan.requests.map((request) => (
                <details key={request.label} className="min-w-0 rounded-lg border border-slate-800 bg-slate-950/40 px-3 py-2.5">
                  <summary className="cursor-pointer text-sm text-slate-200">
                    {t(requestNames[request.label] ?? request.label)}
                    <code className="ml-2 break-words text-xs text-slate-400">{t(request.label)}</code>
                  </summary>
                  <pre className="mt-3 whitespace-pre-wrap break-words rounded-md border border-slate-800 bg-slate-950 p-3 text-xs leading-relaxed text-slate-200">
                    <code>{t(request.statement.replace(/ (FROM|WHERE|ORDER BY|LIMIT) /g, '\n$1 '))}</code>
                  </pre>
                </details>
              ))}
            </div>
          </section>

          {run && total ? (
            <>
              <section className="soc-panel min-w-0" aria-labelledby="jmeter-load">
                <header className="soc-panel-header">
                  <div>
                    <h2 id="jmeter-load" className="soc-panel-title">{t("Comparación por nivel de carga")}</h2>
                    <p className="mt-1 text-sm text-slate-400">{t("p95 y p99 en milisegundos. Selecciona una ejecución para ver cada consulta.")}</p>
                  </div>
                </header>
                <div className="grid min-w-0 gap-3 p-4 xl:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
                  <LatencyChart runs={planRuns} />
                  <div className="soc-scroll-x min-w-0">
                    <table className="soc-table min-w-[470px]">
                      <caption className="sr-only">{t("Mediciones del plan por nivel de carga")}</caption>
                      <thead><tr>{['Ejecución', 'Muestras', 'Muestras/s', 'p95', 'p99', 'Errores'].map((label) => (
                        <th key={label} className="soc-th" scope="col">{language === 'en' && label === 'Media' ? 'Mean' : language === 'en' && label === 'Consulta' ? 'Query' : t(label)}</th>
                      ))}</tr></thead>
                      <tbody>{planRuns.map((item) => {
                        const sample = totalFor(item);
                        if (!sample) return null;
                        const { run_id, stage, parameters } = item.metadata;
                        return (
                          <tr key={run_id}>
                            <th className="soc-td" scope="row">
                              <button type="button" className="soc-tab whitespace-nowrap" aria-pressed={run_id === run.metadata.run_id}
                                onClick={() => setRunId(run_id)}>
                                {t(parameters.threads === 1 ? '1 hilo' : parameters.threads + ' hilos')}
                                <span className="ml-1.5 text-xs text-slate-400">{t(stageNames[stage])}</span>
                              </button>
                            </th>
                            <td className="soc-td tabular-nums">{t(format(sample.samples))}</td>
                            <td className="soc-td tabular-nums">{t(format(sample.throughput_samples_s, 3))}</td>
                            <td className="soc-td tabular-nums">{t(format(sample.p95_ms))}{t(" ms")}</td>
                            <td className="soc-td tabular-nums">{t(format(sample.p99_ms))}{t(" ms")}</td>
                            <td className="soc-td tabular-nums">{t(format(sample.errors))}</td>
                          </tr>
                        );
                      })}</tbody>
                    </table>
                  </div>
                </div>
              </section>

              <div className="grid grid-cols-2 gap-3 lg:grid-cols-4" aria-label={t("Totales de la ejecución seleccionada")}>
                <KpiCard label={t("Muestras medidas")} value={format(total.samples)} />
                <KpiCard label={t("Tasa de error")} value={format(total.error_pct, 2) + ' %'} tone={total.errors ? 'warn' : 'ok'} />
                <KpiCard label={t("Latencia p95")} value={format(total.p95_ms) + ' ms'} />
                <KpiCard label={t("Rendimiento")} value={format(total.throughput_samples_s, 3)} hint="muestras/s" />
              </div>

              <section className="soc-panel min-w-0" aria-labelledby="jmeter-run">
                <header className="soc-panel-header">
                  <div>
                    <h2 id="jmeter-run" className="soc-panel-title">{t("Detalle por consulta · ")}{t(stageNames[run.metadata.stage])}</h2>
                    <p className="mt-1 text-sm text-slate-400">
                      {t(dateFormat().format(new Date(run.metadata.started_utc)))}{t(" (Lima) · JMeter ")}{t(run.metadata.jmeter)} ·
                      {' '}{t(run.metadata.parameters.duration)}{t(" s de duración · ")}{t(run.metadata.parameters.rampup)}{t(" s de arranque ·")}{' '}{t(format(run.metadata.think_ms / 1000, 2))}{t(" s de pausa por consulta")}</p>
                  </div>
                  <button type="button" className="soc-btn-secondary" disabled={download.isPending}
                    onClick={() => download.mutate(() => jmeterApi.samples(run.metadata.run_id))}>
                    <Download size={16} aria-hidden="true" />{t(" Descargar resultados .jtl")}</button>
                </header>
                <div className="soc-scroll-x">
                  <table className="soc-table min-w-[650px]">
                    <caption className="sr-only">{t("Muestras y latencia por consulta para la ejecución seleccionada")}</caption>
                    <thead><tr>{['Consulta', 'Muestras', 'Errores', 'Media', 'p95', 'p99', 'Máximo'].map((label) => (
                      <th key={label} scope="col" className="soc-th">{language === 'en' && label === 'Media' ? 'Mean' : language === 'en' && label === 'Consulta' ? 'Query' : t(label)}</th>
                    ))}</tr></thead>
                    <tbody>{run.statistics.filter((row) => row.label !== 'TOTAL').map((row) => (
                      <tr key={row.label}>
                        <th scope="row" className="soc-td text-left font-medium">
                          {t(requestNames[row.label] ?? row.label)}
                          <code className="block text-xs font-normal text-slate-400">{t(row.label)}</code>
                        </th>
                        <td className="soc-td tabular-nums">{t(format(row.samples))}</td>
                        <td className="soc-td tabular-nums">{t(format(row.errors))}</td>
                        <td className="soc-td tabular-nums">{t(format(row.mean_ms, 1))}{t(" ms")}</td>
                        <td className="soc-td tabular-nums">{t(format(row.p95_ms))}{t(" ms")}</td>
                        <td className="soc-td tabular-nums">{t(format(row.p99_ms))}{t(" ms")}</td>
                        <td className="soc-td tabular-nums">{t(format(row.max_ms))}{t(" ms")}</td>
                      </tr>
                    ))}</tbody>
                  </table>
                </div>
                <p className="px-4 py-3 text-xs text-slate-400">{t("Las cifras excluyen PRECHECK. El JTL original incluye esa comprobación previa.")}</p>
              </section>
            </>
          ) : <EmptyState title={t("Sin mediciones archivadas")} description={t("El plan está disponible para descargar.")} />}
        </>
      ) : null}
    </div>
  );
}
