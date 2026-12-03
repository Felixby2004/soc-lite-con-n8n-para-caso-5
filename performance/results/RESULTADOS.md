# Resultados reales de JMeter · consultas Cyber Soft

**Fecha: 18 de noviembre de 2026 (America/Lima, UTC−05).** Se ejecutaron los dos planes, secuencialmente, con 1/2/4 hilos. Son mediciones locales descriptivas de demostración, no capacidad productiva ni validación de eficacia de los modelos.

## Resumen por escenario

Las métricas excluyen PRECHECK, Smoke y Warmup. Una muestra es una solicitud HTTP o una consulta SQL JDBC. El TOTAL mezcla las rutas del plan; no sustituye el detalle por consulta.

| Plan | Escenario | Hilos | Ramp-up s | Duración configurada s | Muestras | Error % | Throughput muestras/s | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Http | Baseline | 1 | 5 | 30 | 27 | 0.00 | 0.969 | 72 | 144 |
| Http | Step1 | 2 | 10 | 45 | 79 | 0.00 | 1.807 | 98 | 129 |
| Http | Step2 | 4 | 15 | 60 | 201 | 0.00 | 3.428 | 85 | 147 |
| Jdbc | Baseline | 1 | 5 | 30 | 29 | 0.00 | 1.009 | 22 | 165 |
| Jdbc | Step1 | 2 | 10 | 45 | 82 | 0.00 | 1.871 | 18 | 168 |
| Jdbc | Step2 | 4 | 15 | 60 | 211 | 0.00 | 3.594 | 16 | 74 |

## Detalle por consulta

| Plan / escenario | Consulta | n | Error % | Muestras/s | p95 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|
| Http / Baseline | HTTP_ML_dataset | 9 | 0.00 | 0.349 | 144 | 144 |
| Http / Baseline | HTTP_ML_runs | 9 | 0.00 | 0.351 | 71 | 71 |
| Http / Baseline | HTTP_ML_methodology | 9 | 0.00 | 0.352 | 33 | 33 |
| Http / Step1 | HTTP_ML_dataset | 27 | 0.00 | 0.623 | 128 | 129 |
| Http / Step1 | HTTP_ML_runs | 26 | 0.00 | 0.627 | 67 | 67 |
| Http / Step1 | HTTP_ML_methodology | 26 | 0.00 | 0.627 | 37 | 108 |
| Http / Step2 | HTTP_ML_dataset | 69 | 0.00 | 1.177 | 108 | 135 |
| Http / Step2 | HTTP_ML_runs | 66 | 0.00 | 1.184 | 78 | 251 |
| Http / Step2 | HTTP_ML_methodology | 66 | 0.00 | 1.185 | 37 | 168 |
| Jdbc / Baseline | JDBC_ML_runs | 15 | 0.00 | 0.522 | 165 | 165 |
| Jdbc / Baseline | JDBC_access_period | 14 | 0.00 | 0.527 | 22 | 22 |
| Jdbc / Step1 | JDBC_ML_runs | 42 | 0.00 | 0.958 | 17 | 168 |
| Jdbc / Step1 | JDBC_access_period | 40 | 0.00 | 0.961 | 18 | 28 |
| Jdbc / Step2 | JDBC_ML_runs | 107 | 0.00 | 1.823 | 16 | 95 |
| Jdbc / Step2 | JDBC_access_period | 104 | 0.00 | 1.826 | 15 | 20 |

## Condiciones y procedencia

- Autorización final del responsable: M1#3, M2#4 y M3#5 completados; trabajos de entrenamiento, build, importación, exportación y QA automatizada pausados durante la secuencia. Se preservaron las dos ejecuciones históricas. HTTP y JDBC nunca se midieron simultáneamente.
- Host compartido Windows 11, Intel i7-1255U, 12 procesadores lógicos, 16 837 500 928 bytes de RAM física. Generador Windows y servicios Docker en el mismo equipo. Se observaron 26 procesos Chrome del usuario: no se cerraron ni se presupone equipo aislado. RAM/CPU sólo muestreadas antes de etapas; no hay monitorización continua ni evidencia para descartar picos breves.
- HTTP `localhost:8080` atravesando el proxy del despliegue. Token de admin de demostración obtenido fuera de carga, sólo en memoria; no renovación bajo carga y no prueba de RBAC mínimo. Los tres GET incorporan autenticación y escritura interna de auditoría del middleware; no se deshabilitó ese coste.
- HTTP dataset: `scope=demo`, 1200 eventos sintéticos, 900 esperados/300 anómalos, 100 días de 2025-01-01 a 2025-04-10. La petición usa `days=90`, pero el demo fijo devuelve 100 días. No son 1200 filas de la tabla JDBC.
- JDBC: PostgreSQL 15.19, conexión TCP a loopback `127.0.0.1:55432/soclite`, rol `soclite_perf_ro`, SELECT preparados, pool individual por hilo, READ_COMMITTED/autocommit. Período fijo `[2026-01-01T00:00:00Z,2027-01-01T00:00:00Z)`. Consultas devuelven 5 ejecuciones demo y 7 accesos demo-vpn sintéticos de noviembre de 2026; no datos operativos ni volumen representativo de producción.
- Antes de cada plan JDBC, un PRECHECK con login real confirmó usuario efectivo, `default_transaction_read_only=on` y cero privilegios DML sobre tablas de negocio; el log registra `statement_timeout=5s`. Sin membresías ni CREATE en negocio/public/DB. TEMP heredado de PUBLIC permanece: no se afirma sandbox absoluto de funciones PostgreSQL.
- JMeter 5.6.3, Temurin 25+36-LTS, pgJDBC 42.7.14; heap 128–384 MiB y metaspace 192 MiB. Avisos deprecados Unsafe/escaneo de plugins presentes, sin fallo de los planes finales. Groovy 3.0.20 incluido es incompatible con Java 25 (major 69): se descartaron las validaciones fallidas y se usaron aserciones nativas/BeanShell sin cambiar la instalación.
- Pausa de 1000 ms **antes de cada consulta**; modelo cerrado, máximos nominales 1/2/4 consultas/s por plan. Ramp-up incluido en duración. Timeout/conexión, aserciones y composición de consultas en el [protocolo](<../README.md>).

**Comprobación del dataset HTTP antes/después:** idéntico semánticamente; SHA256 canónico `3491c0c62371cee8026b0f0ee268945126b3fee34fbe73b341527bcee6e13c63`. Este hash resume el JSON agregado capturado. Huella EDA del conjunto usada por el motor ML: `45a8da30c3df66687770fa45fd109d9b1aae429da47ad1563c35bdbfb8d84093`. Las tablas consultadas se verifican por conteos/estados/procedencia; la DB completa no es inmutable porque crece auditoría.

## Interpretación y límites

- Se observaron **629 consultas objetivo y 0 errores** en las seis ejecuciones finales. No se agregaron cifras simuladas ni se reutilizó el Smoke como línea base.
- Una ejecución corta por escenario, sin repeticiones ni intervalos de confianza. En rutas con n<100, p99 es prácticamente el máximo; los cambios entre escalones no prueban mejoras/regresiones significativas. Los percentiles TOTAL mezclan rutas distintas y reflejan también arranque/conexión del nuevo proceso.
- Warmup separado de 20 s por plan excluido; cada escenario abre un proceso JMeter nuevo, por lo que no elimina el cold-start del cliente ni la primera conexión de cada hilo. Se conserva esa primera muestra, sin recortar outliers a posteriori.
- Throughput calculado como n/(última finalización−primer inicio) de cada grupo. Incluye ramp-up y pausas entre consultas, excluye pausa anterior a la primera. No es tasa estable, no se suman exactamente tasas por ruta. `elapsed` en ms excluye el timer, incluye trabajo del cliente/conexión según sampler; no mide sólo SQL del servidor.
- Error%=100×fallos/n, incluyendo aserciones HTTP/SQL/JSON y duración 5000 ms. Percentiles de todos los samples objetivo, rango más próximo `ceil(p×n)`. El presupuesto de 5000 ms es provisional y no un SLO de negocio validado.
- No se evaluaron estrés, saturación, soak, fallos, entrenamiento bajo concurrencia, grandes períodos ni lecturas operativas. No extrapolar estos resultados a producción. Pendiente estudio con volumen representativo, varias repeticiones y generador/servidor separados.

## Evidencia auditable y reproducción

[CSV completo](<evidence/summary.csv>) · [JSON con estadísticas/metadata/SHA256](<evidence/summary.json>) · [entorno](<evidence/environment.json>) · [guardas de recursos](<evidence/resource-checks.json>) · [verificación JDBC de lectura](<evidence/jdbc-readonly-checks.json>) · [DB después](<evidence/db-after.json>) · [comprobaciones de snapshot](<evidence/snapshot-checks.json>) · [dataset antes](<evidence/http-dataset-before.json>) · [dataset después](<evidence/http-dataset-after.json>)

| Ejecución UTC | Inicio / fin UTC | Evidencia | SHA256 JTL |
|---|---|---|---|
| 20261118T183807664Z-http-baseline | 2026-11-18T18:38:07.6746828Z / 2026-11-18T18:38:40.6135713Z | [JTL](<evidence/20261118T183807664Z-http-baseline/samples.jtl>) · [condiciones](<evidence/20261118T183807664Z-http-baseline/metadata.json>) | `befcbfcbcf88e04ea5ee544e35dd79689528ba949d4f981b4ec4f0142a6decf4` |
| 20261118T183842451Z-http-step1 | 2026-11-18T18:38:42.4653482Z / 2026-11-18T18:39:31.1462395Z | [JTL](<evidence/20261118T183842451Z-http-step1/samples.jtl>) · [condiciones](<evidence/20261118T183842451Z-http-step1/metadata.json>) | `14c7a21895c066d53887d2010bea3c0b365969017b5a229bfc0cc461bdb9faae` |
| 20261118T183933040Z-http-step2 | 2026-11-18T18:39:33.0502487Z / 2026-11-18T18:40:36.6717339Z | [JTL](<evidence/20261118T183933040Z-http-step2/samples.jtl>) · [condiciones](<evidence/20261118T183933040Z-http-step2/metadata.json>) | `71bbbd480a7edb9c18e70a076e615d1aadf82f80c38427dbcede9639a87f026a` |
| 20261118T184123985Z-jdbc-baseline | 2026-11-18T18:41:23.9968591Z / 2026-11-18T18:41:58.1001537Z | [JTL](<evidence/20261118T184123985Z-jdbc-baseline/samples.jtl>) · [condiciones](<evidence/20261118T184123985Z-jdbc-baseline/metadata.json>) | `a239cd73d45de39faac112565ec4467087d3017c5fb31a6f55e2efc3c0e80a6c` |
| 20261118T184159890Z-jdbc-step1 | 2026-11-18T18:41:59.9055155Z / 2026-11-18T18:42:49.1469356Z | [JTL](<evidence/20261118T184159890Z-jdbc-step1/samples.jtl>) · [condiciones](<evidence/20261118T184159890Z-jdbc-step1/metadata.json>) | `9ab959bf267bcac66b0ee665431b097a176aaef883fee66520181602ecdde8b1` |
| 20261118T184251022Z-jdbc-step2 | 2026-11-18T18:42:51.0321271Z / 2026-11-18T18:43:55.1000956Z | [JTL](<evidence/20261118T184251022Z-jdbc-step2/samples.jtl>) · [condiciones](<evidence/20261118T184251022Z-jdbc-step2/metadata.json>) | `dd62f58f06000ecc8e37c69e474add1aa3a126fd8255fc3367f94aceeddccbd7` |

Las metadata preservan SHA256 de cada plan, parámetros, configuración no secreta, RAM inicial y condiciones. JTL original y metadata revisados se archivaron; logs completos y secretos permanecen locales ignorados. La reproducción usa [lanzador](<../scripts/run-jmeter.ps1>), [resumidor](<../scripts/summarize.py>) y [archivador](<../scripts/archive_evidence.py>). Tests unitarios de percentiles/error/ventana: 2/2 aprobados; sus fixtures sintéticos nunca se publican como mediciones.
