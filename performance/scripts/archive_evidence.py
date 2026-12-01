"""Archive explicitly selected reviewed results, never copy secret-bearing logs.
Copies only JTL CSV fields produced by this package and non-secret metadata.
Still review assertions/URLs before publishing; no generic secret detector is complete.
"""
import argparse
import csv
import json
from pathlib import Path
import shutil

FIELDS = ['timeStamp','elapsed','label','responseCode','responseMessage','threadName','dataType','success','failureMessage','bytes','sentBytes','grpThreads','allThreads','URL','Latency','IdleTime','Connect']
p=argparse.ArgumentParser()
p.add_argument('directories',type=Path,nargs='+')
p.add_argument('--output',type=Path,required=True)
a=p.parse_args()
for source in a.directories:
    metadata=json.loads((source/'metadata.json').read_text(encoding='utf-8-sig'))
    if metadata['stage'] not in ('Baseline','Step1','Step2'):
        raise SystemExit('Only final measured Baseline/Step1/Step2 may be archived here')
    destination=a.output/metadata['run_id']
    if destination.exists():raise SystemExit(f'Refusing overwrite: {destination}')
    with (source/'samples.jtl').open(encoding='utf-8-sig',newline='') as f:
        reader=csv.DictReader(f)
        if reader.fieldnames != FIELDS:raise SystemExit('Unexpected JTL schema; inspect manually before sharing')
        rows=list(reader)
    if not any(not r['label'].startswith('PRECHECK_') for r in rows):raise SystemExit('No measured samples')
    if any('bearer ' in str(r).lower() or 'password=' in str(r).lower() for r in rows):raise SystemExit('Possible secret in JTL')
    serialized=json.dumps(metadata).lower()
    if 'db_password' in serialized or 'access_token' in serialized or 'http_token' in serialized:raise SystemExit('Possible secret in metadata')
    destination.mkdir(parents=True)
    shutil.copyfile(source/'samples.jtl',destination/'samples.jtl')
    shutil.copyfile(source/'metadata.json',destination/'metadata.json')
    print(metadata['run_id'])
