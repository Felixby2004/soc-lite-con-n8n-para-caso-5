import { downloadBlob, http } from './client';

export type PlanCode = 'http' | 'jdbc';
export type JMeterStage = 'Baseline' | 'Step1' | 'Step2';

export interface JMeterQuery {
  label: string;
  samples: number;
  errors: number;
  error_pct: number;
  throughput_samples_s: number;
  mean_ms: number;
  p95_ms: number;
  p99_ms: number;
  max_ms: number;
}

export interface JMeterRun {
  metadata: {
    run_id: string;
    target: 'Http' | 'Jdbc';
    stage: JMeterStage;
    jmeter: string;
    started_utc: string;
    think_ms: number;
    parameters: { threads: number; rampup: number; duration: number };
  };
  statistics: JMeterQuery[];
}

interface JMeterPlan {
  code: PlanCode;
  filename: string;
  requests: { label: string; statement: string }[];
}

interface JMeterOverview {
  plans: JMeterPlan[];
  runs: JMeterRun[];
}

const root = '/admin/jmeter';

export const jmeterApi = {
  overview: () => http.get<JMeterOverview>(root),
  plan: (code: PlanCode, filename: string) => downloadBlob(`${root}/plans/${code}`, undefined, filename),
  samples: (runId: string) => downloadBlob(`${root}/runs/${encodeURIComponent(runId)}/jtl`, undefined, `${runId}.jtl`),
};
