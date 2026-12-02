import { locale } from '@/i18n/locale';
import { t, useLanguage } from '@/i18n/language';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { CheckCircle2, Database, Download, ExternalLink, Globe2, RefreshCw, ShieldAlert } from 'lucide-react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { chartTooltip } from '@/components/chartTooltip';
import { datasetsApi, EVENT_LABELS, PUBLIC_SOURCE } from '@/api/datasets';
import { useAuth } from '@/context/AuthContext';
import { useToast } from '@/components/Toast';
import { ErrorState } from '@/components/States';
import { KpiCard, type KpiTone } from '@/components/KpiCard';
import { formatDateTime, saveBlob } from '@/utils/format';
import { getErrorMessage } from '@/utils/errors';

export default function PublicDataset(): JSX.Element {
  useLanguage();
  const { hasPermission } = useAuth();
  const toast = useToast();
  const client = useQueryClient();
  const query = useQuery({ queryKey: ['public-dataset'], queryFn: datasetsApi.summary });
  const importer = useMutation({
    mutationFn: datasetsApi.import,
    onSuccess: (result) => {
      toast.success('Importación completada', `${result.imported} nuevos; ${result.skipped} ya existentes.`);
      void client.invalidateQueries();
    },
    onError: (error) => toast.error('No se pudo importar', getErrorMessage(error)),
  });
  const exporter = useMutation({
    mutationFn: datasetsApi.export,
    onSuccess: (file) => saveBlob(file.blob, file.filename),
    onError: (error) => toast.error('No se pudo exportar', getErrorMessage(error)),
  });
  if (query.isPending) return <p className="text-slate-400">{t("Cargando registros reales…")}</p>;
  if (query.isError) return <ErrorState message={t(getErrorMessage(query.error))} onRetry={() => void query.refetch()} />;
  const data = query.data;
  const chart = data.event_types.map((item) => ({ ...item, label: t(EVENT_LABELS[item.name] ?? item.name) }));
  const failureCount = data.event_types.find((item) => item.name === 'authentication_failed')?.count ?? 0;
  const acceptedCount = data.event_types.find((item) => item.name === 'authentication_accepted')?.count ?? 0;
  const metrics = [
    ['Registros reales importados', data.imported_records, Database, 'accent'],
    ['IP de origen distintas', data.unique_ips, Globe2, 'default'],
    ['Registros de fallo', failureCount, ShieldAlert, 'warn'],
    ['Registros de acceso aceptado', acceptedCount, CheckCircle2, 'ok'],
  ] as const satisfies ReadonlyArray<readonly [string, number, typeof Database, KpiTone]>;
  return (
    <div className="space-y-5">
      <header className="soc-page-header">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold text-slate-100"><Database className="text-cyan-400" size={22} />{t("Datos reales de autenticación")}</h1>
          <p className="mt-1 text-sm text-slate-400">{t("OpenSSH · Loghub · muestra pública de un servidor real de laboratorio")}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          {hasPermission('reports:export') && (
            <button
              type="button"
              className="soc-btn-secondary"
              disabled={exporter.isPending || !data.imported_records}
              onClick={() => exporter.mutate()}
            >
              <Download size={15} aria-hidden="true" />
              {t(exporter.isPending ? 'Exportando…' : 'Exportar datos reales')}
            </button>
          )}
          {hasPermission('settings:write') && <button type="button" className="soc-btn-primary" disabled={importer.isPending} onClick={() => importer.mutate()}><RefreshCw size={15} aria-hidden="true" />{t(importer.isPending ? 'Importando…' : 'Importar dataset')}</button>}
        </div>
      </header>
      <p className="rounded-lg border border-cyan-900 bg-cyan-950/30 p-4 text-sm leading-relaxed text-cyan-100">{t("Este panel consulta exclusivamente registros reales importados en PostgreSQL. Los ")}{t(data.other_records)}{t(" registros de otras fuentes, incluida la demo, quedan fuera de sus métricas. El triaje IA del despliegue actual sigue en modo simulado. Los fallos de acceso observados no equivalen a ataques confirmados.")}</p>
      <section className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4" aria-label={t("Indicadores del dataset real")}>
        {metrics.map(([label, value, Icon, tone]) => (
          <KpiCard key={label} label={t(label)} value={value.toLocaleString(locale('es-PE'))} icon={<Icon size={15} />} tone={tone} />
        ))}
      </section>
      {!data.imported_records && <p className="text-amber-300">{t("El archivo oficial está disponible. Un administrador debe importarlo para cargar sus 2.000 registros en la base de datos.")}</p>}
      <section className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <article className="soc-panel min-w-0 p-5">
          <h2 className="font-semibold text-slate-100">{t("Eventos observados")}</h2><p className="mt-1 text-xs text-slate-400">{t("Clasificación por contenido del log. Una sesión puede producir varios registros; no son intentos únicos ni ataques confirmados.")}</p>
          {chart.length > 0 && (
            <ResponsiveContainer width="100%" height={300}>
              <BarChart data={chart} layout="vertical" margin={{ left: 10, right: 20, top: 15 }}>
                <CartesianGrid stroke="var(--chart-grid)" />
                <XAxis type="number" stroke="var(--chart-text)" allowDecimals={false} />
                <YAxis type="category" dataKey="label" width={155} stroke="var(--chart-text)" fontSize={11} />
                <Tooltip {...chartTooltip} />
                <Bar dataKey="count" name={t("Registros")} fill="var(--chart-accent)" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          )}
        </article>
        <article className="soc-panel min-w-0 p-5">
          <h2 className="font-semibold text-slate-100">{t("IP con mayor número de registros")}</h2><p className="mt-1 text-xs text-slate-400">{t("Frecuencia en la muestra; no es una lista de IP maliciosas.")}</p>
          {data.top_ips.length > 0 && (
            <ResponsiveContainer width="100%" height={300}>
              <BarChart data={data.top_ips} layout="vertical" margin={{ left: 5, right: 20, top: 15 }}>
                <CartesianGrid stroke="var(--chart-grid)" />
                <XAxis type="number" stroke="var(--chart-text)" allowDecimals={false} />
                <YAxis type="category" dataKey="name" width={120} stroke="var(--chart-text)" fontSize={11} />
                <Tooltip {...chartTooltip} />
                <Bar dataKey="count" name={t("Registros")} fill="var(--chart-secondary)" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          )}
        </article>
      </section>
      <section className="soc-panel p-5">
        <div className="flex flex-wrap items-center justify-between gap-2"><h2 className="font-semibold text-slate-100">{t("Evidencias del archivo original")}</h2><Link className="text-sm text-cyan-400 hover:underline" to={`/alerts?source_name=${encodeURIComponent(PUBLIC_SOURCE)}`}>{t("Ver todos los registros en Alertas →")}</Link></div>
        <p className="mt-1 text-xs text-slate-400">{t("Primeras 20 líneas. La fecha original carece de año y zona horaria; las fechas del módulo Alertas corresponden a la importación.")}</p>
        <div className="soc-scroll-x mt-4" role="region" aria-label={t("Tabla de evidencias del archivo original")} tabIndex={0}>
          <table className="w-full text-left text-xs text-slate-200">
            <thead className="text-slate-400">
              <tr>
                {['Línea', 'Hora original', 'Tipo observado', 'Usuario', 'IP origen', 'Detalle'].map((label) => (
                  <th className="p-2" key={label} scope="col">{t(label)}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {data.sample.map((row) => (
                <tr key={row.id} className="border-t border-slate-800">
                  <td className="p-2 font-mono">{t(row.line)}</td>
                  <td className="whitespace-nowrap p-2">{t(row.timestamp)}</td>
                  <td className="p-2">{t(EVENT_LABELS[row.event_type])}</td>
                  <td className="p-2 font-mono">{row.username ?? 'No disponible'}</td>
                  <td className="p-2 font-mono">{t(row.source_ip ?? 'No disponible')}</td>
                  <td className="whitespace-nowrap p-2">
                    <Link className="soc-link" to={`/alerts/${row.id}`}>{t("Ver log #")}{row.id}</Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
      <section className="soc-panel space-y-3 p-5 text-sm text-slate-300">
        <h2 className="font-semibold text-slate-100">{t("Procedencia y alcance")}</h2>
        <p>{t(data.manifest.sampling)}</p><p>{t(data.manifest.timestamp_note)}</p><p>{t(data.manifest.ground_truth)}{t(" No se fabrican año, ubicación, IP de destino ni veredictos de compromiso.")}</p>
        <p><strong>{t("Última importación:")}</strong> {t(data.last_import ? formatDateTime(data.last_import) : 'Pendiente')} · <strong>{t("Nombres de usuario observados:")}</strong> {t(data.unique_users)}</p>
        <p><strong>{t("SHA-256 del archivo original:")}</strong> <span className="break-all font-mono text-xs">{data.manifest.sha256}</span></p>
        <p><strong>{t("Versión de la fuente:")}</strong> <span className="break-all font-mono text-xs">{t(data.manifest.commit)}</span> · {t(data.parser_version)}</p>
        <p>{t(data.manifest.usage)}</p><p>{t(data.manifest.citation)}</p>
        <div className="flex flex-wrap gap-4 text-cyan-400"><a href={data.manifest.homepage} target="_blank" rel="noreferrer">{t("Fuente oficial ")}<ExternalLink className="inline" size={13} /></a><a href={data.manifest.download_url} target="_blank" rel="noreferrer">{t("Archivo original")}</a><a href={data.manifest.citation_url} target="_blank" rel="noreferrer">{t("Publicación científica")}</a></div>
      </section>
    </div>
  );
}
