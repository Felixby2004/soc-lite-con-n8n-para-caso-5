"""Summarize measured JTL CSVs, never fabricate rows. Python stdlib only.
Percentiles: nearest rank ceil(p*N), include failed samples; timings milliseconds.
Throughput: samples/(last completion - first start), seconds. Exclude PRECHECK_*.
"""
import argparse
import csv
import hashlib
import json
import math
from pathlib import Path


def summarize(path):
    with path.open(encoding='utf-8-sig', newline='') as source:
        rows = list(csv.DictReader(source))
    rows = [r for r in rows if not r['label'].startswith('PRECHECK_')]
    if not rows:
        raise ValueError(f'No target samples: {path}')
    groups = {'TOTAL': rows}
    for row in rows:
        groups.setdefault(row['label'], []).append(row)
    result = []
    for name, items in groups.items():
        elapsed = sorted(int(r['elapsed']) for r in items)
        start = min(int(r['timeStamp']) for r in items)
        end = max(int(r['timeStamp']) + int(r['elapsed']) for r in items)
        window = (end - start) / 1000
        failures = sum(r['success'].lower() != 'true' for r in items)
        result.append(dict(label=name, samples=len(items), errors=failures,
            error_pct=round(100*failures/len(items), 4), window_s=round(window, 3),
            throughput_samples_s=round(len(items)/window, 4) if window else None,
            p95_ms=elapsed[math.ceil(.95*len(elapsed))-1],
            p99_ms=elapsed[math.ceil(.99*len(elapsed))-1],
            min_ms=elapsed[0], max_ms=elapsed[-1],
            mean_ms=round(sum(elapsed)/len(elapsed), 3),
            percentile_warning='n<100: p99 muy próximo al máximo; evidencia descriptiva' if len(items)<100 else 'Sin IC; una sola repetición no demuestra capacidad'))
    return result


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('directories', nargs='+', type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    evidence=[]
    for directory in args.directories:
        jtl=directory/'samples.jtl'
        metadata=json.loads((directory/'metadata.json').read_text(encoding='utf-8-sig'))
        evidence.append(dict(metadata=metadata,jtl_sha256=hashlib.sha256(jtl.read_bytes()).hexdigest(),statistics=summarize(jtl)))
    args.output.mkdir(exist_ok=True, parents=True)
    (args.output/'summary.json').write_text(json.dumps(evidence,ensure_ascii=False,indent=2),encoding='utf-8')
    with (args.output/'summary.csv').open('w',encoding='utf-8-sig',newline='') as f:
        fields=['run_id','target','stage']+list(evidence[0]['statistics'][0])
        writer=csv.DictWriter(f,fieldnames=fields);writer.writeheader()
        for run in evidence:
            for row in run['statistics']:
                writer.writerow({k:run['metadata'][k] for k in ('run_id','target','stage')} | row)
    print(f"Measured {len(evidence)} executions -> {args.output}")

if __name__ == '__main__':
    main()
