import { t, useLanguage } from '@/i18n/language';
import { useState } from 'react';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { LockKeyhole } from 'lucide-react';
import { accessModelsApi, type ModelConfiguration, type RunSummary } from '@/api/accessModels';
import { ConfirmDialog } from '@/components/Modal';
import { usePermission } from '@/context/AuthContext';
import { getErrorMessage } from '@/utils/errors';
import { formatDateTime, saveBlob } from '@/utils/format';
import { algorithmLabel, scopeLabel } from './AccessModelResults';
import { ConfusionMatrix, EvidenceMetrics, PrecisionRecallChart, falsePositiveRate, type EvidenceSeries } from './ModelEvidence';

const algorithms: ModelConfiguration['algorithm'][] = ['logistic', 'tree', 'forest'];
export function ModelFinalComparison({ runs }: { runs: RunSummary[] }): JSX.Element {
  useLanguage();
  const canTrain = usePermission('access:train');
  const client = useQueryClient();
  const [chosen, setChosen] = useState<Record<string, string>>({ logistic: '', tree: '', forest: '' });
  const [confirm, setConfirm] = useState(false);
  const compare = useMutation({ mutationFn: accessModelsApi.compareFinal, onSuccess: () => { void client.invalidateQueries({ queryKey: ['access', 'model-run'] }); } });
  const selected = algorithms.map((algorithm) => runs.find((run) => String(run.id) === chosen[algorithm]));
  const complete = selected.every((run) => run?.status === 'completed');
  const sameScope = complete && new Set(selected.map((run) => run?.configuration.scope)).size === 1;
  const series: EvidenceSeries[] = compare.data ? [...compare.data.models.map((entry) => ({ id: `run-${entry.run_id}`, label: `${algorithmLabel[entry.algorithm]} · #${entry.run_id}`, metrics: entry })), { id: 'rules', label: 'Reglas Cyber Soft', metrics: compare.data.heuristic }] : [];
  function exportCsv(): void {
    const data = compare.data;
    if (!data) return;
    const rows: (string | number | null)[][] = [['Origen', 'SHA-256 conjunto', 'SHA-256 prueba', 'Ejecución / método', 'Eventos prueba', 'AP', 'Precisión', 'Sensibilidad', 'F1', 'Tasa falsos positivos', 'Umbral', 'VP', 'FP', 'FN', 'VN']];
    series.forEach((entry) => { const metrics = entry.metrics; rows.push([scopeLabel[data.scope], data.dataset_sha256, data.test_sha256, entry.label, data.test.events, metrics.average_precision, metrics.precision, metrics.recall, metrics.f1, falsePositiveRate(metrics), metrics.threshold, metrics.confusion.true_positive, metrics.confusion.false_positive, metrics.confusion.false_negative, metrics.confusion.true_negative]); });
    const text = rows.map((row) => row.map((cell) => `"${String(t(cell ?? 'Sin base')).replace(/"/g, '""')}"`).join(';')).join('\r\n');
    saveBlob(new Blob(['\uFEFF', text], { type: 'text/csv;charset=utf-8' }), `comparacion-final-${data.scope}-runs-${data.comparison_run_ids.join('-')}.csv`);
  }
  return <section className="soc-panel space-y-4 p-4 sm:p-5" aria-labelledby="final-title"><header className="flex flex-wrap items-start justify-between gap-3"><div><p className="mb-1 text-xs font-semibold uppercase tracking-wider text-cyan-300">{t("04 · Evaluación confirmatoria")}</p><h3 id="final-title" className="flex items-center gap-2"><LockKeyhole size={17} aria-hidden="true" />{t(" Comparación en prueba final")}</h3><p className="mt-2 max-w-3xl text-sm text-slate-400">{t("Elige una ejecución congelada por modelo, con el mismo origen y huella de datos. El servidor comprueba la cohorte y evalúa los tres modelos y las reglas sobre exactamente los mismos eventos.")}</p></div></header>
    <div className="grid grid-cols-1 gap-3 md:grid-cols-3">{algorithms.map((algorithm) => <label key={algorithm} className="text-xs text-slate-300">{t(algorithmLabel[algorithm])}<select className="soc-input mt-1" disabled={compare.isPending} value={chosen[algorithm]} onChange={(event) => { setChosen({ ...chosen, [algorithm]: event.target.value }); compare.reset(); }}><option value="">{t("Seleccionar ejecución completada")}</option>{runs.filter((run) => run.status === 'completed' && run.configuration.algorithm === algorithm).map((run) => <option key={run.id} value={run.id}>#{run.id} · {t(scopeLabel[run.configuration.scope])} · {t(formatDateTime(run.created_at))}</option>)}</select></label>)}</div>
    <p className="text-xs text-slate-400">{t("El servidor verifica la congelación y rechaza ejecuciones heredadas con prueba ya expuesta. No reentrena ni reajusta umbrales. Los resultados sintéticos y operativos nunca se combinan. Reutilizar esta prueba para nuevas decisiones deja de ser evidencia independiente.")}</p>
    {complete && !sameScope ? <p className="text-sm text-amber-200" role="alert">{t("Selecciona tres ejecuciones del mismo origen; no se pueden mezclar operación y demostración.")}</p> : null}
    {canTrain ? <button type="button" className="soc-btn-primary" disabled={!complete || !sameScope || compare.isPending} onClick={() => setConfirm(true)}>{t(compare.isPending ? 'Evaluando cohorte congelada…' : 'Abrir prueba final y comparar M1–M3')}</button> : <p className="text-xs text-slate-400">{t("Abrir la prueba final requiere el permiso access:train. Las evaluaciones ya abiertas se consultan en el detalle de cada ejecución.")}</p>}
    {compare.isError ? <p className="text-sm text-red-300" role="alert">{t(getErrorMessage(compare.error))}</p> : null}
    {!complete ? <p className="rounded-lg border border-slate-800 p-3 text-xs text-slate-400">{t("Falta seleccionar una ejecución completada de cada modelo. Si no aparecen opciones, entrena los candidatos viables sobre la misma muestra.")}</p> : null}
    {compare.data ? <section className="space-y-4 border-t border-slate-800 pt-4" aria-label={t("Resultados de comparación final")}><header className="flex flex-wrap justify-between gap-3"><div><h4>{t("Prueba final · ")}{t(scopeLabel[compare.data.scope])}</h4><p className="mt-1 text-xs text-slate-400">{t(compare.data.test.events)}{t(" eventos etiquetados · ")}{t(compare.data.test.days)}{t(" días UTC · abierta ")}{t(formatDateTime(compare.data.opened_at))}{t(" · runs ")}{compare.data.comparison_run_ids.map((id) => `#${id}`).join(', ')}</p></div><button type="button" className="soc-btn-secondary" onClick={exportCsv}>{t("Exportar tabla CSV")}</button></header>{compare.data.scope === 'demo' ? <p className="text-xs text-amber-200">{t("Demostración sintética: verifica el software, no mide eficacia en producción.")}</p> : <p className="text-xs text-slate-400">{t("Sólo eventos revisados: la selección humana puede sesgar prevalencia y rendimiento.")}</p>}<EvidenceMetrics series={series} /><div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">{series.map((entry) => <ConfusionMatrix key={entry.id} metrics={entry.metrics} title={t(entry.label)} />)}</div><PrecisionRecallChart series={series} figureId={`prueba-final-${compare.data.scope}-runs-${compare.data.comparison_run_ids.join('-')}`} /><p className="break-all text-xs text-slate-400">{t("SHA-256 conjunto: ")}{compare.data.dataset_sha256}<br />{t("SHA-256 prueba común: ")}{compare.data.test_sha256}</p></section> : null}
    <ConfirmDialog open={confirm} title={t("Abrir prueba final congelada")} message={t("Confirma que modelos, umbrales y criterio de comparación ya están fijados. Esta acción revela la prueba reservada para M1–M3 y reglas; no debe utilizarse para seguir ajustando modelos.")} confirmLabel={t("Confirmar y evaluar")} tone="warning" loading={compare.isPending} onConfirm={() => { setConfirm(false); compare.mutate(algorithms.map((algorithm) => Number(chosen[algorithm]))); }} onCancel={() => setConfirm(false)} />
  </section>;
}
