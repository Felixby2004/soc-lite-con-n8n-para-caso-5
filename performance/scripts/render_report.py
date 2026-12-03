"""Render Spanish Markdown from real archived summary, with provenance links.
Run only after all authorized measured stages have completed and been archived.
"""
import hashlib
import json
from pathlib import Path

root=Path(__file__).resolve().parents[1]
evidence=root/'results'/'evidence'
runs=json.loads((evidence/'summary.json').read_text(encoding='utf-8'))
environment=json.loads((evidence/'environment.json').read_text(encoding='utf-8'))
before=json.loads((evidence/'http-dataset-before.json').read_text(encoding='utf-8-sig'))
after=json.loads((evidence/'http-dataset-after.json').read_text(encoding='utf-8-sig'))
canonical=lambda data:json.dumps(data,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode('utf-8')
checks={'http_dataset_semantically_equal_before_after':before==after,
        'dataset_canonical_sha256_before':hashlib.sha256(canonical(before)).hexdigest(),
        'dataset_canonical_sha256_after':hashlib.sha256(canonical(after)).hexdigest(),
        'scope':before['scope'],'demo_version':before['demo_version'],'events':before['events'],
        'days':before['days'],'eda_dataset_sha256':before['eda']['dataset_sha256'],'total_target_samples':sum(run['statistics'][0]['samples'] for run in runs),
        'total_target_errors':sum(run['statistics'][0]['errors'] for run in runs)}
(evidence/'snapshot-checks.json').write_text(json.dumps(checks,ensure_ascii=False,indent=2),encoding='utf-8')
lines=['# Resultados reales de JMeter · consultas Cyber Soft','',
'**Fecha: 18 de noviembre de2026 (America/Lima, UTC−05).** Se ejecutaron los dos planes, secuencialmente, con1/2/4 hilos. Son mediciones locales descriptivas de demostración, no capacidad productiva ni validación de eficacia de los modelos.','',
'## Resumen por escenario','',
'Las métricas excluyen PRECHECK, Smoke y Warmup. Una muestra es una solicitud HTTP o una consulta SQL JDBC. El TOTAL mezcla las rutas del plan; no sustituye el detalle por consulta.','',
'| Plan | Escenario | Hilos | Ramp-up s | Duración configurada s | Muestras | Error % | Throughput muestras/s | p95 ms | p99 ms |',
'|---|---|---:|---:|---:|---:|---:|---:|---:|---:|']
for run in runs:
    m=run['metadata'];s=run['statistics'][0];p=m['parameters']
    lines.append(f"| {m['target']} | {m['stage']} | {p['threads']} | {p['rampup']} | {p['duration']} | {s['samples']} | {s['error_pct']:.2f} | {s['throughput_samples_s']:.3f} | {s['p95_ms']} | {s['p99_ms']} |")
lines+=['','## Detalle por consulta','',
'| Plan / escenario | Consulta | n | Error % | Muestras/s | p95 ms | p99 ms |',
'|---|---|---:|---:|---:|---:|---:|']
for run in runs:
    m=run['metadata']
    for s in run['statistics'][1:]:
        lines.append(f"| {m['target']} / {m['stage']} | {s['label']} | {s['samples']} | {s['error_pct']:.2f} | {s['throughput_samples_s']:.3f} | {s['p95_ms']} | {s['p99_ms']} |")
lines+=['','## Condiciones y procedencia','',
'- Autorización final del responsable: M1#3, M2#4 y M3#5 completados; trabajos de entrenamiento, build, importación, exportación y QA automatizada pausados durante la secuencia. Se preservaron las dos ejecuciones históricas. HTTP y JDBC nunca se midieron simultáneamente.',
'- Host compartido Windows 11, Intel i7-1255U, 12 procesadores lógicos, 16 837 500 928 bytes de RAM física. Generador Windows y servicios Docker en el mismo equipo. Se observaron 26 procesos Chrome del usuario: no se cerraron ni se presupone equipo aislado. RAM/CPU sólo muestreadas antes de etapas; no hay monitorización continua ni evidencia para descartar picos breves.',
'- HTTP `localhost:8080` atravesando el proxy del despliegue. Token de admin de demostración obtenido fuera de carga, sólo en memoria; no renovación bajo carga y no prueba de RBAC mínimo. Los tres GET incorporan autenticación y escritura interna de auditoría del middleware; no se deshabilitó ese coste.',
'- HTTP dataset: `scope=demo`, 1200 eventos sintéticos, 900 esperados/300 anómalos, 100 días de 2025-01-01 a 2025-04-10. La petición usa `days=90`, pero el demo fijo devuelve 100 días. No son 1200 filas de la tabla JDBC.',
'- JDBC: PostgreSQL 15.19, conexión TCP a loopback `127.0.0.1:55432/soclite`, rol `soclite_perf_ro`, SELECT preparados, pool individual por hilo, READ_COMMITTED/autocommit. Período fijo `[2026-01-01T00:00:00Z,2027-01-01T00:00:00Z)`. Consultas devuelven 5 ejecuciones demo y 7 accesos demo-vpn sintéticos de noviembre de 2026; no datos operativos ni volumen representativo de producción.',
'- Antes de cada plan JDBC, un PRECHECK con login real confirmó usuario efectivo, `default_transaction_read_only=on` y cero privilegios DML sobre tablas de negocio; el log registra `statement_timeout=5s`. Sin membresías ni CREATE en negocio/public/DB. TEMP heredado de PUBLIC permanece: no se afirma sandbox absoluto de funciones PostgreSQL.',
'- JMeter5.6.3,Temurin25+36-LTS,pgJDBC42.7.14; heap128–384MiB y metaspace192MiB. Avisos deprecados Unsafe/escaneo de plugins presentes, sin fallo de los planes finales. Groovy3.0.20 incluido es incompatible con Java25 (major69): se descartaron las validaciones fallidas y se usaron aserciones nativas/BeanShell sin cambiar la instalación.',
'- Pacing1000ms **antes de cada consulta**; modelo cerrado, máximos nominales1/2/4 consultas/s por plan. Ramp-up incluido en duración. Timeout/conexión,aserciones y composición de consultas en el [protocolo](<../README.md>).',
'',f"**Comprobación del dataset HTTP antes/después:** {'idéntico semánticamente' if before==after else 'CAMBIÓ: revisar antes de comparar'}; SHA256 canónico `{checks['dataset_canonical_sha256_before']}`. Este hash resume el JSON agregado capturado. Huella EDA del conjunto usada por el motor ML: `{checks['eda_dataset_sha256']}`. Las tablas consultadas se verifican por conteos/estados/procedencia; la DB completa no es inmutable porque crece auditoría.",
'', '## Interpretación y límites','',
f"- Se observaron **{checks['total_target_samples']} consultas objetivo y{checks['total_target_errors']} errores** en las seis ejecuciones finales. No se agregaron cifras simuladas ni se reutilizó el Smoke como línea base.",
'- Una ejecución corta por escenario, sin repeticiones ni intervalos de confianza. En rutas con n<100, p99 es prácticamente el máximo; los cambios entre escalones no prueban mejoras/regresiones significativas. Los percentiles TOTAL mezclan rutas distintas y reflejan también arranque/conexión del nuevo proceso.',
'- Warmup separado de20s por plan excluido; cada escenario abre un proceso JMeter nuevo, por lo que no elimina el cold-start del cliente ni la primera conexión de cada hilo. Se conserva esa primera muestra, sin recortar outliers a posteriori.',
'- Throughput calculado como n/(última finalización−primer inicio) de cada grupo. Incluye ramp-up y pausas entre consultas, excluye pausa anterior a la primera. No es tasa estable, no se suman exactamente tasas por ruta. `elapsed` en ms excluye el timer, incluye trabajo del cliente/conexión según sampler; no mide sólo SQL del servidor.',
'- Error%=100×fallos/n, incluyendo aserciones HTTP/SQL/JSON y duración5000ms. Percentiles de todos los samples objetivo, rango más próximo `ceil(p×n)`. El presupuesto5000ms es provisional y no un SLO de negocio validado.',
'- No se evaluaron estrés,saturación,soak,fallos,entrenamiento bajo concurrencia,grandes períodos ni lecturas operativas. No extrapolar estos resultados a producción. Pendiente estudio con volumen representativo, varias repeticiones y generador/servidor separados.',
'', '## Evidencia auditable y reproducción','',
'[CSV completo](<evidence/summary.csv>) · [JSON con estadísticas/metadata/SHA256](<evidence/summary.json>) · [entorno](<evidence/environment.json>) · [guardas de recursos](<evidence/resource-checks.json>) · [verificación JDBC de lectura](<evidence/jdbc-readonly-checks.json>) · [DB después](<evidence/db-after.json>) · [comprobaciones de snapshot](<evidence/snapshot-checks.json>) · [dataset antes](<evidence/http-dataset-before.json>) · [dataset después](<evidence/http-dataset-after.json>)','',
'| Ejecución UTC | Inicio / fin UTC | Evidencia | SHA256 JTL |',
'|---|---|---|---|']
for run in runs:
    m=run['metadata'];rid=m['run_id']
    lines.append(f"| {rid} | {m['started_utc']} / {m['finished_utc']} | [JTL](<evidence/{rid}/samples.jtl>) · [condiciones](<evidence/{rid}/metadata.json>) | `{run['jtl_sha256']}` |")
lines+=['','Las metadata preservan SHA256 de cada plan, parámetros,configuración no secreta,RAM inicial y condiciones. JTL original y metadata revisados se archivaron; logs completos y secretos permanecen locales ignorados. La reproducción usa [lanzador](<../scripts/run-jmeter.ps1>),[resumidor](<../scripts/summarize.py>) y [archivador](<../scripts/archive_evidence.py>). Tests unitarios de percentiles/error/ventana:2/2 aprobados; sus fixtures sintéticos nunca se publican como mediciones.','']
report='\n'.join(lines)
for old,new in {
    'de2026':'de 2026', 'con1/2/4':'con 1/2/4', 'JMeter5.6.3':'JMeter 5.6.3',
    ',Temurin25':', Temurin 25', ',pgJDBC42.7.14':', pgJDBC 42.7.14',
    'heap128–384MiB':'heap 128–384 MiB', 'metaspace192MiB':'metaspace 192 MiB',
    'Groovy3.0.20':'Groovy 3.0.20', 'Java25':'Java 25', 'major69':'major 69',
    'Pacing1000ms':'Pausa de 1000 ms', 'nominales1/2/4':'nominales 1/2/4',
    'Timeout/conexión,aserciones':'Timeout/conexión, aserciones',
    'y0 errores':'y 0 errores', 'de20s':'de 20 s', 'duración5000ms':'duración 5000 ms',
    'presupuesto5000ms':'presupuesto de 5000 ms', 'estrés,saturación,soak,fallos,entrenamiento':'estrés, saturación, soak, fallos, entrenamiento',
    'concurrencia,grandes':'concurrencia, grandes', 'parámetros,configuración':'parámetros, configuración',
    'secreta,RAM':'secreta, RAM', ':2/2':': 2/2', '>),[resumidor]':'>), [resumidor]'
}.items(): report=report.replace(old,new)
(root/'results'/'RESULTADOS.md').write_text(report,encoding='utf-8')
print(f"Rendered {len(runs)} real executions; target samples={checks['total_target_samples']}, errors={checks['total_target_errors']}")
