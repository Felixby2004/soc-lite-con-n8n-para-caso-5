"""Descarga evidencia ya medida; no entrena ni abre la prueba reservada."""
from pathlib import Path
import json
import os
import urllib.parse
import urllib.request
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'docs' / 'evidencias'
BASE = os.environ.get('SOC_BASE_URL', 'http://localhost:8080') + '/api/v1'

def request(route, token=None, data=None, form=False):
    headers = {'Authorization': f'Bearer {token}'} if token else {}
    if data is not None:
        if form:
            body = urllib.parse.urlencode(data).encode()
            headers['Content-Type'] = 'application/x-www-form-urlencoded'
        else:
            body = json.dumps(data).encode()
            headers['Content-Type'] = 'application/json'
    else:
        body = None
    with urllib.request.urlopen(urllib.request.Request(BASE + route, data=body, headers=headers), timeout=180) as response:
        return response.read()

session = json.loads(request('/auth/login', data={'username': os.environ.get('SOC_USER', 'admin'), 'password': os.environ.get('SOC_PASSWORD', 'Admin123!')}, form=True))
token = session['access_token']
try:
    comparison = json.loads((OUT / 'comparacion-final.json').read_text(encoding='utf-8'))
    manifest = []
    for run_id in comparison['comparison_run_ids']:
        run = json.loads(request(f'/access/models/runs/{run_id}', token))
        assert run['status'] == 'completed' and run['result']['final_evaluation'], 'La prueba final no se ha abierto en la interfaz.'
        assert 'artifact' not in run, 'No publicar artefactos con prueba privada.'
        (OUT / f'ejecucion-{run_id}.json').write_text(json.dumps(run, ensure_ascii=False, indent=2), encoding='utf-8')
        for extension in ('pdf', 'docx', 'xlsx'):
            target = OUT / f'modelo-accesos-demo-run-{run_id}.{extension}'
            content = request(f'/access/models/runs/{run_id}/export?format={extension}', token)
            assert len(content) > 1000
            assert content.startswith(b'%PDF') if extension == 'pdf' else content.startswith(b'PK')
            target.write_bytes(content)
            if extension != 'pdf':
                with ZipFile(target) as archive:
                    assert archive.testzip() is None
            manifest.append({'run_id': run_id, 'scope': run['configuration']['scope'], 'algorithm': run['configuration']['algorithm'], 'file': target.name, 'bytes': len(content), 'dataset_sha256': run['result']['dataset_sha256'], 'test_sha256': run['result']['test_sha256']})
            print(f'OK {target.name}: {len(content)} bytes')
    for route, filename in [('/access/models/methodology', 'parametrizacion-api.json'), ('/access/models/dataset?scope=demo&days=90', 'eda-demo.json'), ('/access/models/dataset?scope=operation&days=90', 'eda-operacion.json')]:
        content = json.loads(request(route, token))
        (OUT / filename).write_text(json.dumps(content, ensure_ascii=False, indent=2), encoding='utf-8')
    (OUT / 'exportaciones.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding='utf-8')
finally:
    request('/auth/logout', token, data={'refresh_token': session['refresh_token']})
