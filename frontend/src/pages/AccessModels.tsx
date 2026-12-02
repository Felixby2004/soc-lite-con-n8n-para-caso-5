import { locale } from '@/i18n/locale';
import { t, useLanguage } from '@/i18n/language';
import { useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { chartTooltip } from '@/components/chartTooltip';
import { ExternalLink, FlaskConical, LockKeyhole, Play, RefreshCw } from 'lucide-react';
import { accessModelsApi, type ModelConfiguration, type ModelDataset, type RunDetail, type RunStatus } from '@/api/accessModels';
import { EmptyState, ErrorState, Loading } from '@/components/States';
import { usePermission } from '@/context/AuthContext';
import { getErrorMessage } from '@/utils/errors';
import { formatDateTime } from '@/utils/format';
import { AccessModelResults, PartitionTable, algorithmLabel, formatPercent, scopeLabel } from './AccessModelResults';
import { MethodologyFlow, ModelCards, formatParams } from './ModelMethodology';
import { ModelFinalComparison } from './ModelFinalComparison';
import { filterRuns } from '@/utils/modelEvidence';
import { ModelParallel } from './ModelParallel';

const statusLabel: Record<RunStatus, string> = { queued: 'En cola', running: 'Entrenando', completed: 'Completada · ver evidencia', failed: 'Fallida / interrumpida' };
const isActive = (status?: RunStatus): boolean => status === 'queued' || status === 'running';
const coverageLabel: Record<string, string> = { ip: 'Dirección IP', device: 'Dispositivo', vpn_network_known: 'Tipo de red conocido', vpn_or_proxy: 'VPN / proxy', geolocation: 'Geolocalización', schedule: 'Horario', history: 'Historial previo' };

function DatasetDetails({ dataset }: { dataset: ModelDataset }): JSX.Element {
  useLanguage();
  const eda = dataset.eda;
  return <div className="space-y-4 border-t border-slate-800 pt-4">
    <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-6">{[
      ['Eventos del período', dataset.total_events], ['Con etiqueta', dataset.events], ['Esperados', dataset.expected], ['Anómalos', dataset.anomalous],
      ['Sin etiqueta', eda?.unlabeled_events ?? Math.max(0, dataset.total_events - dataset.events)], ['Duplicados excluidos', eda?.duplicates],
    ].map(([label, value]) => <div className="rounded-lg bg-slate-950/60 p-3" key={label}><p className="text-xs text-slate-400">{t(label)}</p><p className="mt-1 font-mono text-xl text-slate-100">{t(typeof value === 'number' ? value.toLocaleString(locale('es-PE')) : 'Sin evidencia')}</p></div>)}</div>
    <p className="text-xs text-slate-400">{t("Período etiquetado: ")}{t(dataset.from_at ? formatDateTime(dataset.from_at) : 'Sin fecha')} → {t(dataset.to_at ? formatDateTime(dataset.to_at) : 'Sin fecha')} · {t(dataset.days)}{t(" días UTC · ")}{t(dataset.scope === 'demo' ? `${eda?.synthetic_events ?? dataset.events} eventos sintéticos; no prueban eficacia operativa.` : 'Etiquetas de revisión humana; no se usan accesos sin etiqueta para entrenar.')}</p>
    {dataset.reason ? <p className="rounded-lg border border-amber-900/70 bg-amber-950/30 p-3 text-sm text-amber-200" role="status"><strong>{t("No es posible entrenar todavía.")}</strong> {t(dataset.reason)}</p> : <p className="text-xs text-cyan-300">{t("Desarrollo y validación tienen ambas clases en los períodos requeridos para entrenar.")}</p>}
    {dataset.final_reason ? <p className="rounded-lg border border-amber-900/70 bg-amber-950/30 p-3 text-sm text-amber-200" role="status"><strong>{t("Evaluación final pendiente.")}</strong> {t(dataset.final_reason)}</p> : null}
    {dataset.partitions ? <PartitionTable data={dataset.partitions} /> : null}
    {eda ? <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
      <section className="rounded-lg border border-slate-800 p-4"><h4 className="text-sm">{t("Cobertura de señales")}</h4><p className="mt-1 text-xs text-slate-400">{t(eda.coverage_population)}{t(". Ausencia no equivale a comportamiento esperado.")}</p><ul className="mt-3 space-y-3">{Object.entries(eda.coverage).map(([key, item]) => <li key={key}><div className="mb-1 flex justify-between gap-2 text-xs text-slate-300"><span>{t(coverageLabel[key] ?? key)}</span><span>{t(item.present)} / {item.total} · {t(formatPercent(item.ratio))}</span></div><progress className="block h-1.5 w-full accent-cyan-400" aria-label={t(`Cobertura de ${coverageLabel[key] ?? key}`)} max={Math.max(item.total, 1)} value={item.present} /></li>)}</ul></section>
      <section className="space-y-3 rounded-lg border border-slate-800 p-4 text-xs text-slate-400"><h4 className="text-sm">{t("Procedencia y trazabilidad")}</h4><p>{t("Fuentes: ")}{Object.entries(eda.sources).map(([source, count]) => `${source} (${count})`).join(' · ') || 'Sin datos'}</p><p>{t("Atributos: ")}<span className="font-mono text-slate-300">{t(eda.feature_version)}</span></p><p className="break-all">{t("SHA-256: ")}<span className="font-mono">{eda.dataset_sha256}</span></p><p>{t(eda.duplicate_policy)}</p><p>{t(eda.selection_bias)}</p><details><summary className="cursor-pointer text-slate-300">{t("Límites de la evidencia")}</summary><ul className="mt-2 list-disc space-y-1 pl-4">{eda.limitations.map((warning) => <li key={warning}>{t(warning)}</li>)}</ul></details></section>
    </div> : <p className="text-xs text-slate-400">{t("La API no ha publicado evidencia EDA ampliada para esta muestra.")}</p>}
    <details className="rounded-lg border border-slate-800 p-3 text-xs text-slate-400"><summary className="cursor-pointer text-slate-300">{t("Preprocesamiento y atributos disponibles")}</summary><p className="mt-2">{t("Fechas UTC y variables disponibles al acceder; transformaciones aprendidas dentro de cada pliegue. Se excluyen identidad de cuenta, nota de revisión y puntaje heurístico total. El LLM explica señales para el triaje; no entrena estos clasificadores.")}</p><ul className="mt-3 grid gap-2 sm:grid-cols-2">{dataset.features.map((feature) => <li className="flex justify-between gap-2" key={feature.label}><span>{t(feature.label)}</span><span>{t(feature.present)}{t(" presentes / activos")}</span></li>)}</ul></details>
  </div>;
}

function TrialMonitor({ run }: { run: RunDetail }): JSX.Element {
  useLanguage();
  const [chosenFold, setChosenFold] = useState<number | null>(null);
  const trials = run.progress.trials;
  const available = Array.from(new Set(trials.map((trial) => trial.fold)));
  const fold = chosenFold ?? available[available.length - 1];
  const rows = trials.filter((trial) => trial.fold === fold);
  const elapsed = run.started_at && run.finished_at ? (new Date(run.finished_at).getTime() - new Date(run.started_at).getTime()) / 1000 : null;
  return <article className="soc-panel space-y-3 p-4" aria-labelledby="optuna-title">
    <header className="flex flex-wrap items-start justify-between gap-3"><div><h3 id="optuna-title">{t("Optuna · ejecución #")}{run.id}</h3><p className="mt-1 text-sm text-slate-400" aria-live="polite">{t(statusLabel[run.status])} · {t(run.progress.completed)}{t(" de ")}{run.progress.total}{t(" ensayos · ")}{t(elapsed === null ? 'Duración pendiente' : `${elapsed.toLocaleString(locale('es-PE'), { maximumFractionDigits: 1 })} s de duración real`)}</p></div>{available.length ? <label className="text-xs text-slate-300">{t("Búsqueda")}<select className="soc-input mt-1" value={fold} onChange={(event) => setChosenFold(Number(event.target.value))}>{available.map((entry) => <option key={entry} value={entry}>{trials.find((trial) => trial.fold === entry)?.stage !== 'outer' ? 'Ajuste final en desarrollo' : `Pliegue externo ${entry}`}</option>)}</select></label> : null}</header>
    <p className="text-xs text-slate-400">{t("Semilla ")}{run.configuration.seed} · {t(run.configuration.trials)}{t(" ensayos y ")}{t(run.configuration.timeout_seconds ?? 120)}{t(" s por búsqueda · objetivo: Average Precision interna. «Ajuste final» no abre la prueba final.")}</p>
    <progress className="h-2 w-full accent-cyan-400" aria-label={t("Avance de Optuna")} max={Math.max(run.progress.total, 1)} value={run.progress.completed} />
    {run.error ? <p className="text-sm text-red-300" role="alert">{t(run.error)}</p> : null}
    {rows.length ? <>
      <div className="h-52" role="img" aria-label={t("Evolución de precisión promedio y mejor valor por ensayo; valores exactos en la tabla siguiente")}><ResponsiveContainer width="100%" height="100%"><LineChart data={rows} margin={{ top: 8, right: 12, bottom: 2, left: -15 }}><CartesianGrid stroke="var(--chart-grid)" strokeDasharray="3 3" /><XAxis dataKey="number" tick={{ fill: 'var(--chart-text)', fontSize: 11 }} /><YAxis domain={[0, 1]} tick={{ fill: 'var(--chart-text)', fontSize: 11 }} /><Tooltip {...chartTooltip} formatter={(value: number) => formatPercent(value)} /><Legend wrapperStyle={{ fontSize: 12 }} /><Line type="linear" dataKey="value" name={t("AP interna")} stroke="var(--chart-accent)" dot isAnimationActive={false} /><Line type="stepAfter" dataKey="best" name={t("Mejor hasta ahora")} stroke="var(--chart-secondary)" dot={false} isAnimationActive={false} /></LineChart></ResponsiveContainer></div>
      <details className="text-sm text-slate-300"><summary className="cursor-pointer">{t("Ensayos y parámetros · alternativa accesible al gráfico")}</summary><div className="soc-scroll-x"><table className="soc-table mt-2 min-w-[520px]"><thead><tr>{['Ensayo', 'Estado', 'AP interna', 'Parámetros'].map((label) => <th scope="col" className="soc-th" key={label}>{t(label)}</th>)}</tr></thead><tbody>{rows.map((trial) => <tr key={trial.number}><td className="soc-td">{t(trial.number)}</td><td className="soc-td">{({ COMPLETE: 'Completado', FAIL: 'Fallido', PRUNED: 'Podado', RUNNING: 'En curso', WAITING: 'En espera' } as Record<string, string>)[trial.state] ?? trial.state}</td><td className="soc-td">{t(formatPercent(trial.value))}</td><td className="soc-td font-mono text-xs">{t(formatParams(trial.params))}</td></tr>)}</tbody></table></div></details>
      <ModelParallel trials={rows} />
    </> : <p className="text-sm text-slate-400">{t("Aún no hay ensayos publicados por el trabajador.")}</p>}
    {run.result ? <p className="break-words rounded-lg bg-slate-950/70 p-3 text-xs text-slate-300">{t("Parámetros seleccionados: ")}<span className="font-mono">{t(formatParams(run.result.best_params))}</span></p> : null}
  </article>;
}

export function AccessModels({ demoEnabled }: { demoEnabled: boolean }): JSX.Element {
  useLanguage();
  const canTrain = usePermission('access:train');
  const client = useQueryClient();
  const [config, setConfig] = useState<ModelConfiguration>({ scope: demoEnabled ? 'demo' : 'operation', algorithm: 'logistic', days: 90, trials: 8, seed: 42, timeout_seconds: 120 });
  const [selected, setSelected] = useState<number | null>(null);
  const [filters, setFilters] = useState({ algorithm: '', scope: '', status: '' });
  const methodology = useQuery({ queryKey: ['access', 'methodology'], queryFn: accessModelsApi.methodology, staleTime: 300000 });
  const trainingInWeb = methodology.data?.training_in_web !== false;
  const streamlitUrl = methodology.data?.streamlit_url;
  const dataset = useQuery({ queryKey: ['access', 'model-dataset', config.scope, config.days], queryFn: () => accessModelsApi.dataset(config.scope, config.days) });
  const history = useQuery({ queryKey: ['access', 'model-runs'], queryFn: accessModelsApi.runs, refetchInterval: (query) => query.state.data?.some((run) => isActive(run.status)) ? 3500 : false });
  const runs = history.data ?? [];
  const visibleRuns = filterRuns(runs, filters);
  const runId = selected ?? visibleRuns[0]?.id;
  const detail = useQuery({ queryKey: ['access', 'model-run', runId], queryFn: () => accessModelsApi.run(runId!), enabled: runId !== undefined, refetchInterval: (query) => isActive(query.state.data?.status) ? 1200 : false });
  const start = useMutation({ mutationFn: accessModelsApi.start, onSuccess: (run) => { client.setQueryData(['access', 'model-run', run.id], run); setSelected(run.id); void client.invalidateQueries({ queryKey: ['access', 'model-runs'] }); }, onError: () => { void client.invalidateQueries({ queryKey: ['access', 'model-runs'] }); } });
  const active = runs.some((run) => isActive(run.status)) || isActive(detail.data?.status);
  function submit(event: FormEvent<HTMLFormElement>): void { event.preventDefault(); if (!active && !start.isPending && dataset.data && !dataset.data.reason) start.mutate(config); }
  return <section className="space-y-6" aria-label={t("Laboratorio de modelos de detección")}>
    <header className="model-hero soc-panel flex flex-wrap items-center justify-between gap-4 p-5">
      <div className="flex min-w-0 items-start gap-3">
        <span className="soc-brand-symbol"><FlaskConical size={18} aria-hidden="true" /></span>
        <div className="min-w-0">
          <h2 className="text-xl sm:text-2xl">{t("Entrenamiento y evaluación de modelos")}</h2>
          <p className="mt-1 text-sm leading-relaxed text-slate-400">{t("Detectores de accesos anómalos de VPN y Active Directory · Caso 05")}</p>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <span className="inline-flex items-center gap-2 rounded-full border border-slate-700 px-3 py-2 text-xs text-slate-300">
          <LockKeyhole size={14} aria-hidden="true" />{t(" Prueba final separada")}</span>
        {streamlitUrl ? <a className="soc-btn-secondary" href={streamlitUrl} target="_blank" rel="noopener noreferrer">
          <ExternalLink size={15} aria-hidden="true" />{t("Abrir motor Streamlit")}
        </a> : null}
      </div>
    </header>
    {methodology.isPending ? <Loading label={t("Cargando diseño experimental…")} /> : null}
    {methodology.isError ? <ErrorState message={t(getErrorMessage(methodology.error))} onRetry={() => void methodology.refetch()} /> : null}
    {methodology.data ? <MethodologyFlow data={methodology.data} /> : null}
    <article className="soc-panel space-y-4 p-4 sm:p-5"><header className="flex flex-wrap items-start justify-between gap-3"><div><h3>{t("EDA y preparación de la muestra")}</h3></div><div className="flex flex-wrap gap-3"><label className="text-xs text-slate-300">{t("Origen")}<select className="soc-input mt-1" value={config.scope} onChange={(event) => setConfig({ ...config, scope: event.target.value as ModelConfiguration['scope'] })}>{demoEnabled ? <option value="demo">{t("Demostración sintética")}</option> : null}<option value="operation">{t("Operación revisada")}</option></select></label>{config.scope === 'operation' ? <label className="text-xs text-slate-300">{t("Período")}<select className="soc-input mt-1" value={config.days} onChange={(event) => setConfig({ ...config, days: Number(event.target.value) })}>{[14, 30, 90, 180, 365].map((days) => <option value={days} key={days}>{t("Últimos ")}{t(days)}{t(" días")}</option>)}</select></label> : null}<button type="button" className="soc-btn-secondary self-end" onClick={() => void dataset.refetch()} disabled={dataset.isFetching} aria-label={t("Actualizar muestra")}><RefreshCw size={15} aria-hidden="true" /></button></div></header>{dataset.isPending ? <Loading label={t("Consultando muestra real de la API…")} /> : null}{dataset.isError ? <ErrorState message={t(getErrorMessage(dataset.error))} onRetry={() => void dataset.refetch()} /> : null}{dataset.data ? <DatasetDetails dataset={dataset.data} /> : null}</article>
    {methodology.data ? <ModelCards data={methodology.data} selected={config.algorithm} onSelect={(algorithm) => setConfig({ ...config, algorithm })} /> : null}
    {!trainingInWeb ? <article className="soc-panel space-y-2 p-4 sm:p-5">
      <h3>{t("Entrenamiento en Streamlit")}</h3>
      <p className="text-sm text-slate-400">{t(streamlitUrl
        ? "Abre el motor Streamlit para entrenar los tres modelos con la muestra sintética y evaluar la prueba reservada."
        : "El enlace al motor Streamlit aún no está configurado.")}</p>
    </article> : null}
    {trainingInWeb && methodology.data ? <article className="soc-panel space-y-4 p-4 sm:p-5"><div><h3>{t("Configurar una ejecución")}</h3><p className="mt-1 text-sm text-slate-400">{t("TPE sobre desarrollo; umbral por F1 en validación. El entrenamiento no revela la prueba final.")}</p></div>{canTrain ? <form className="grid items-end gap-3 sm:grid-cols-2 xl:grid-cols-5" onSubmit={submit}><label className="text-xs text-slate-300">{t("Modelo")}<select className="soc-input mt-1" value={config.algorithm} onChange={(event) => setConfig({ ...config, algorithm: event.target.value as ModelConfiguration['algorithm'] })}>{Object.entries(algorithmLabel).map(([value, label]) => <option value={value} key={value}>{t(label)}</option>)}</select></label><label className="text-xs text-slate-300">{t("Ensayos por búsqueda")}<input className="soc-input mt-1" type="number" required min={3} max={25} value={config.trials} onChange={(event) => setConfig({ ...config, trials: Number(event.target.value) })} /></label><label className="text-xs text-slate-300">{t("Tiempo máximo por búsqueda (s)")}<input className="soc-input mt-1" type="number" required min={10} max={900} value={config.timeout_seconds} onChange={(event) => setConfig({ ...config, timeout_seconds: Number(event.target.value) })} /></label><label className="text-xs text-slate-300">{t("Semilla")}<input className="soc-input mt-1" type="number" required min={0} max={999999} value={config.seed} onChange={(event) => setConfig({ ...config, seed: Number(event.target.value) })} /></label><button className="soc-btn-primary" type="submit" disabled={start.isPending || active || !dataset.data || dataset.isError || dataset.isFetching || Boolean(dataset.data.reason)}><Play size={15} aria-hidden="true" />{t(start.isPending ? 'Encolando…' : 'Entrenar modelo')}</button></form> : <p className="text-sm text-slate-400">{t("Tu rol permite consultar modelos. Iniciar entrenamientos requiere el permiso access:train.")}</p>}{active ? <p className="text-xs text-amber-200" role="status">{t("Hay una ejecución activa. Se bloquean nuevos envíos para evitar duplicados.")}</p> : null}{start.isError ? <p className="text-sm text-red-300" role="alert">{t(getErrorMessage(start.error))}</p> : null}</article> : null}
    <section className="soc-panel p-4 sm:p-5" aria-labelledby="runs-title"><header className="flex flex-wrap items-center justify-between gap-3"><div><h3 id="runs-title">{t("Historial de ejecuciones")}</h3></div><span className="text-xs text-slate-400" aria-live="polite">{visibleRuns.length}{t(" de ")}{runs.length}{t(" ejecuciones")}</span></header><div className="my-4 grid gap-3 sm:grid-cols-3"><label className="text-xs text-slate-300">{t("Filtrar por modelo")}<select className="soc-input mt-1" value={filters.algorithm} onChange={(event) => setFilters({ ...filters, algorithm: event.target.value })}><option value="">{t("Todos los modelos")}</option>{Object.entries(algorithmLabel).map(([value, label]) => <option key={value} value={value}>{t(label)}</option>)}</select></label><label className="text-xs text-slate-300">{t("Filtrar por origen")}<select className="soc-input mt-1" value={filters.scope} onChange={(event) => setFilters({ ...filters, scope: event.target.value })}><option value="">{t("Todos los orígenes")}</option><option value="demo">{t("Demostración sintética")}</option><option value="operation">{t("Operación revisada")}</option></select></label><label className="text-xs text-slate-300">{t("Filtrar por estado")}<select className="soc-input mt-1" value={filters.status} onChange={(event) => setFilters({ ...filters, status: event.target.value })}><option value="">{t("Todos los estados")}</option>{Object.entries(statusLabel).map(([value, label]) => <option key={value} value={value}>{t(label)}</option>)}</select></label></div>{history.isPending ? <Loading label={t("Cargando ejecuciones…")} /> : null}{history.isError ? <ErrorState message={t(getErrorMessage(history.error))} onRetry={() => void history.refetch()} /> : null}{history.data && !visibleRuns.length ? <EmptyState title={t(runs.length ? 'No hay coincidencias' : 'Aún no hay ejecuciones')} description={t(runs.length ? 'Ajusta los filtros para consultar otras ejecuciones.' : 'Revisa los datos y entrena el primer candidato.')} /> : null}{visibleRuns.length ? <div className="soc-scroll-x"><table className="soc-table min-w-[700px]"><caption className="sr-only">{t("Ejecuciones del motor. Abrir una fila muestra ensayos y métricas de validación, no abre prueba final.")}</caption><thead><tr>{['Ejecución', 'Modelo', 'Origen', 'Estado', 'Creada', 'Presupuesto', 'Detalle'].map((label) => <th key={label} scope="col" className="soc-th">{t(label)}</th>)}</tr></thead><tbody>{visibleRuns.map((run) => <tr key={run.id} className={run.id === runId ? 'run-selected' : ''}><th scope="row" className="soc-td font-mono">#{run.id}</th><td className="soc-td">{t(algorithmLabel[run.configuration.algorithm])}</td><td className="soc-td">{t(scopeLabel[run.configuration.scope])}</td><td className="soc-td"><span className={run.status === 'failed' ? 'text-red-300' : run.status === 'completed' ? 'text-cyan-300' : 'text-slate-300'}>{t(statusLabel[run.status])}</span></td><td className="soc-td whitespace-nowrap">{t(formatDateTime(run.created_at))}</td><td className="soc-td whitespace-nowrap">{t(run.configuration.trials)}{t(" ensayos · ")}{t(run.configuration.timeout_seconds ?? 120)}{t(" s / búsqueda")}</td><td className="soc-td"><button type="button" className="soc-btn-secondary" aria-pressed={run.id === runId} aria-label={t(`Abrir ejecución ${run.id}`)} onClick={() => setSelected(run.id)}>{t("Abrir")}</button></td></tr>)}</tbody></table></div> : null}</section>
    {runId !== undefined && detail.isPending ? <Loading label={t("Cargando ejecución…")} /> : null}{detail.isError ? <ErrorState message={t(getErrorMessage(detail.error))} onRetry={() => void detail.refetch()} /> : null}{detail.data ? <TrialMonitor key={detail.data.id} run={detail.data} /> : null}{detail.data?.result ? <AccessModelResults run={{ ...detail.data, result: detail.data.result }} /> : null}
    <ModelFinalComparison runs={runs} />
  </section>;
}
