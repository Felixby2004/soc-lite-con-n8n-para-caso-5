import { downloadBlob, http } from './client';

export interface ModelConfiguration {
  scope: 'demo' | 'operation';
  algorithm: 'logistic' | 'tree' | 'forest';
  days: number;
  trials: number;
  seed: number;
  timeout_seconds: number;
}

export interface Partition {
  events: number;
  anomalous: number;
  expected: number;
  days: number;
  from_at: string | null;
  to_at: string | null;
}

export type Partitions = Record<'development' | 'validation' | 'test', Partition>;

export interface ModelDataset extends Partition {
  total_events: number;
  scope: ModelConfiguration['scope'];
  demo_version: string | null;
  partitions: Partitions | null;
  reason: string | null;
  final_reason: string | null;
  features: { label: string; present: number }[];
  eda?: {
    source_kind: string;
    sources: Record<string, number>;
    feature_version: string;
    dataset_sha256: string;
    reviewed_events: number;
    unlabeled_events: number;
    synthetic_events: number;
    duplicates: number;
    unique_events: number;
    duplicate_policy: string;
    coverage: Record<string, { present: number; total: number; ratio: number | null }>;
    coverage_population: string;
    selection_bias: string;
    limitations: string[];
  };
  population?: { events: number; from_at: string | null; to_at: string | null; coverage_counts: Record<string, number>; sources: Record<string, number> } | null;
}

export type RunStatus = 'queued' | 'running' | 'completed' | 'failed';

export interface RunSummary {
  id: number;
  created_at: string;
  status: RunStatus;
  configuration: ModelConfiguration;
}

export type Parameters = Record<string, string | number | null>;

export interface ModelCard {
  id: string;
  algorithm: ModelConfiguration['algorithm'];
  name: string;
  existing: boolean;
  purpose: string;
  initial: Parameters;
  search: Record<string, { low: number; high: number; log?: boolean } | Array<string | number | null>>;
  fixed: Parameters;
  stopping: string;
  optimization_metric: string;
  sampler: string;
  seed: number;
  trials_per_search: number;
  timeout_seconds_per_search: number;
  pruning: boolean;
  reason: string;
  recommendation: string;
}

export interface Methodology {
  feature_version: string;
  training_in_web: boolean;
  streamlit_url: string | null;
  models: ModelCard[];
  workflow: { id: string; title: string; input: string; transformation: string; evidence: string }[];
  warnings: string[];
}

export interface ModelTrial {
  stage: 'outer' | 'final' | 'development_search';
  fold: number;
  number: number;
  state: string;
  value: number | null;
  best: number;
  params: Parameters;
}

export interface ModelMetrics {
  roc_auc: number;
  average_precision: number;
  precision: number | null;
  recall: number | null;
  specificity: number | null;
  f1: number | null;
  accuracy: number;
  false_positive_rate?: number | null;
  threshold: number;
  confusion: { true_positive: number; false_positive: number; false_negative: number; true_negative: number };
  roc: { x: number; y: number }[];
  pr: { x: number; y: number }[];
}

export interface ModelResult {
  dataset_sha256: string;
  partitions: Partitions;
  outer_folds: { fold: number; train: Partition; validation: Partition; average_precision: number; params: Parameters }[];
  mean_outer_ap: number;
  best_params: Parameters;
  best_inner_ap: number;
  model: ModelMetrics;
  heuristic: ModelMetrics;
  paired: { difference: number; days: number; interval: [number, number] | null; p_value: number | null; replicates: number };
  versions: { scikit_learn: string; optuna: string };
  evaluation_stage?: 'validation' | 'test';
  final_evaluation?: FinalEvaluation | null;
  test_sha256?: string;
  freeze?: { at: string; threshold: number; threshold_criterion: string; test_opened: boolean; signature: string };
  budget?: { sampler: string; seed: number; trials_per_search: number; searches: { fold: number; trials_requested: number; trials_completed: number; duration_seconds: number; stop_reason: string }[]; total_trials: number; duration_seconds: number; stop_reason: string; pruning: boolean; resources: { cpu_count: number; model_n_jobs: number } };
  artifact_verification?: { json_roundtrip: boolean; max_probability_error: number; checked_on: string; events: number };
  preprocessing?: { feature_version: string; timezone: string; scaling: string; fold_policy: string; excluded: string[]; history_policy: string };
  parameter_card?: ModelCard & { selected: Parameters; fit_diagnostics: Record<string, unknown> };
}

export interface FinalEvaluation {
  model: ModelMetrics;
  heuristic: ModelMetrics;
  test?: Partition;
  opened_at?: string;
  test_sha256?: string;
  comparison_run_ids?: number[];
  paired?: ModelResult['paired'];
  subgroups?: { label: string; events: number; reason: string | null; model: ModelMetrics | null; heuristic: ModelMetrics | null }[];
}

export interface FinalComparison {
  dataset_sha256: string;
  scope: ModelConfiguration['scope'];
  test: Partition;
  models: (ModelMetrics & { run_id: number; algorithm: ModelConfiguration['algorithm'] })[];
  heuristic: ModelMetrics;
  comparison_run_ids: number[];
  opened_at: string;
  test_sha256: string;
  warnings?: string[];
}

export interface RunDetail extends RunSummary {
  progress: { completed: number; total: number; trials: ModelTrial[] };
  result: ModelResult | null;
  error: string | null;
  started_at?: string | null;
  finished_at?: string | null;
}

export interface Prediction {
  run_id: number;
  scope: ModelConfiguration['scope'];
  probability: number;
  threshold: number;
  flagged: boolean;
  severity: 'medium' | 'high' | 'critical' | null;
  heuristic: { score: number; baseline_size: number };
  contributions: { code: string; label: string; value: number; reference: number; delta: number }[];
}

const path = '/access/models';

export const accessModelsApi = {
  methodology: () => http.get<Methodology>(`${path}/methodology`, { skipErrorToast: true }),
  compareFinal: (run_ids: number[]) => http.post<FinalComparison>(`${path}/compare-final`, { run_ids }, { skipErrorToast: true }),
  dataset: (scope: ModelConfiguration['scope'], days: number) =>
    http.get<ModelDataset>(`${path}/dataset`, { params: { scope, days }, skipErrorToast: true }),
  runs: () => http.get<RunSummary[]>(`${path}/runs`),
  run: (id: number) => http.get<RunDetail>(`${path}/runs/${id}`, { skipErrorToast: true }),
  start: (body: ModelConfiguration) => http.post<RunDetail>(`${path}/runs`, body, { skipErrorToast: true }),
  export: (id: number, format: 'pdf' | 'docx' | 'xlsx') =>
    downloadBlob(`${path}/runs/${id}/export`, { format }, `modelo-accesos-${id}.${format}`),
  predict: (id: number, input: unknown) =>
    http.post<Prediction>(`${path}/runs/${id}/predict`, input, { skipErrorToast: true }),
};
