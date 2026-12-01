import { ArrowDownToLine, FlaskConical, Layers3, LockKeyhole } from 'lucide-react';
import type { Methodology, ModelCard, ModelConfiguration, Parameters } from '@/api/accessModels';

export function formatParams(params: Parameters): string {
  return Object.entries(params).map(([key, value]) => `${key} = ${typeof value === 'number' ? Number(value.toPrecision(4)).toLocaleString('es-PE') : value ?? 'sin ponderación'}`).join(' · ') || 'Sin parámetros adicionales';
}

function searchText(value: ModelCard['search'][string]): string {
  if (Array.isArray(value)) return value.map((entry) => entry ?? 'sin ponderación').join(' / ');
  return `${value.low.toLocaleString('es-PE')} – ${value.high.toLocaleString('es-PE')}${value.log ? ' (logarítmico)' : ''}`;
}

export function MethodologyFlow({ data }: { data: Methodology }): JSX.Element {
  return <section className="space-y-3" aria-labelledby="workflow-title">
    <div className="flex flex-wrap items-center justify-between gap-2"><h3 id="workflow-title" className="text-sm">De los accesos a la evidencia</h3><span className="text-xs text-slate-400">Cronología por días UTC · 70 / 15 / 15</span></div>
    <ol className="workflow-grid">
      {data.workflow.filter((step) => step.id !== 'final').map((step, index) => <li className="workflow-step" key={step.id}>
        <span className="mb-3 inline-flex h-7 w-7 items-center justify-center rounded-lg bg-cyan-950 text-xs font-bold text-cyan-200">0{index + 1}</span>
        <h4 className="text-sm">{step.title}</h4>
        <dl className="mt-3 space-y-2 text-xs leading-relaxed">
          <div><dt className="font-semibold text-slate-300">Entrada</dt><dd className="text-slate-400">{step.input}</dd></div>
          <div><dt className="font-semibold text-slate-300">Transformación</dt><dd className="text-slate-400">{step.transformation}</dd></div>
          <div><dt className="font-semibold text-cyan-300">Evidencia para avanzar</dt><dd className="text-slate-300">{step.evidence}</dd></div>
        </dl>
      </li>)}
    </ol>
    <p className="flex items-start gap-2 text-xs text-slate-400"><LockKeyhole size={14} className="shrink-0" aria-hidden="true" />La prueba final permanece cerrada durante el desarrollo. Se abre por separado para comparar M1–M3 congelados y las reglas sobre los mismos eventos.</p>
  </section>;
}

export function ModelCards({ data, selected, onSelect }: { data: Methodology; selected: ModelConfiguration['algorithm']; onSelect: (algorithm: ModelConfiguration['algorithm']) => void }): JSX.Element {
  return <section className="space-y-3" aria-labelledby="cards-title">
    <div><h3 id="cards-title">¿Qué parámetros recomendamos y por qué?</h3><p className="mt-1 text-sm text-slate-400">Recomendaciones del motor, no resultados medidos. La selección real se registra por ejecución.</p></div>
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">{data.models.map((card) => <article key={card.algorithm} className="model-card soc-panel flex min-w-0 flex-col p-4" data-selected={selected === card.algorithm}>
      <header className="flex items-start gap-3"><span className="rounded-lg bg-cyan-950 p-2 text-cyan-200" aria-hidden="true">{card.algorithm === 'logistic' ? <ArrowDownToLine size={19} /> : card.algorithm === 'tree' ? <Layers3 size={19} /> : <FlaskConical size={19} />}</span><div><p className="text-xs font-semibold text-cyan-300">{card.id} · {card.existing ? 'Modelo existente' : 'Nuevo candidato'}</p><h4 className="mt-1 text-base">{card.name}</h4></div></header>
      <p className="my-3 text-sm leading-relaxed text-slate-400">{card.purpose}</p>
      <dl className="space-y-3 text-xs leading-relaxed">
        <div><dt className="font-semibold text-slate-300">Inicio recomendado {card.algorithm === 'tree' ? '· propuesta nueva' : card.algorithm === 'forest' ? '· provisional' : '· referencia'}</dt><dd className="mt-1 break-words font-mono text-slate-200">{formatParams(card.initial)}</dd></div>
        <div><dt className="font-semibold text-slate-300">Espacio de búsqueda</dt><dd><ul className="mt-1 space-y-1">{Object.entries(card.search).map(([key, value]) => <li key={key} className="flex flex-wrap justify-between gap-x-2"><span className="font-mono text-slate-400">{key}</span><span className="text-slate-200">{searchText(value)}</span></li>)}</ul></dd></div>
        <div><dt className="font-semibold text-slate-300">Fijos</dt><dd className="mt-1 font-mono text-slate-400">{formatParams(card.fixed)}</dd></div>
        <div><dt className="font-semibold text-slate-300">Optimización y presupuesto inicial</dt><dd className="mt-1 text-slate-400">Average Precision (AP) interna · {card.sampler} · semilla {card.seed} · {card.trials_per_search} ensayos / {card.timeout_seconds_per_search} s por búsqueda.</dd></div>
        <div><dt className="font-semibold text-slate-300">Parada</dt><dd className="mt-1 text-slate-400">{card.stopping} {card.pruning ? 'Con poda.' : `Sin poda: ${card.reason}`}</dd></div>
      </dl>
      <button type="button" className={`mt-4 w-full ${selected === card.algorithm ? 'soc-btn-primary' : 'soc-btn-secondary'}`} aria-pressed={selected === card.algorithm} onClick={() => onSelect(card.algorithm)}>{selected === card.algorithm ? `${card.id} seleccionado` : `Configurar ${card.id}`}</button>
    </article>)}</div>
  </section>;
}
