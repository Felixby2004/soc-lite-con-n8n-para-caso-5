"""Optional authorized local demo only: provision role using existing container.
No deployment/start/build. Password generated locally, sent over stdin, never printed.
Requires explicit --container and --admin-user. Config is ignored by Git.
"""
import argparse
import json
import secrets
import subprocess
from pathlib import Path

root=Path(__file__).resolve().parents[1]
p=argparse.ArgumentParser()
p.add_argument('--container',required=True)
p.add_argument('--admin-user',required=True)
p.add_argument('--database',default='soclite')
a=p.parse_args()
config_path=root/'local'/'config.json'
if config_path.exists():
    raise SystemExit('Local config already exists; refusing to overwrite secrets')
config=json.loads((root/'config.example.json').read_text(encoding='utf-8'))
config['db_password']=secrets.token_urlsafe(36)
role_sql=(root/'sql'/'readonly-role.sql').read_text(encoding='utf-8')
# token_urlsafe contains no SQL quoting characters.
sql=role_sql+f"\nALTER ROLE soclite_perf_ro PASSWORD '{config['db_password']}';\n"
subprocess.run(['docker','exec','-i',a.container,'psql','-U',a.admin_user,'-d',a.database,'-v','ON_ERROR_STOP=1'],input=sql,text=True,check=True)
config_path.parent.mkdir(parents=True,exist_ok=True)
config_path.write_text(json.dumps(config,indent=2),encoding='utf-8')
print('Dedicated role provisioned; local config saved (secret not printed)')
