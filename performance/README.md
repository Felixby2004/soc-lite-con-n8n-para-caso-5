# Pruebas de rendimiento de consultas Cyber Soft

## Consultar la evidencia desde Cyber Soft

Ingresa como Administrador y abre **Administración → Rendimiento JMeter**.
Elige **HTTP · API de Modelos** o **JDBC · PostgreSQL** y selecciona una ejecución
para ver sus resultados por consulta. La vista permite descargar el plan `.jmx`
y el resultado `.jtl`; las mediciones se cargan desde la evidencia archivada.

En JMeter, abre el `.jmx` con **Archivo → Abrir**. Selecciona un sampler HTTP
para ver el método y la ruta. En el plan JDBC, expande el grupo de hilos y
selecciona **JDBC_ML_runs** o **JDBC_access_period** para ver cada `SELECT`.
Para reproducir la visualización, añade un **Informe agregado** si el árbol
aún no lo tiene y carga el `.jtl` desde el campo **Nombre del archivo**.
El informe de escritorio incluye PRECHECK si se abre el JTL original.

## Alcance y estado

Dos planes **independientes** para entorno local autorizado:

- [HTTP ML](<http-ml-queries.jmx>): sólo GET de consulta; nunca entrena, predice, ingesta ni exporta.
- [JDBC PostgreSQL](<jdbc-readonly-queries.jmx>): sólo SELECT preparados, con rol dedicado de lectura.
- [Resultados reales](<results/RESULTADOS.md>): distingue verificaciones técnicas, calentamiento y mediciones. No interpretar un plan preparado como una prueba ejecutada.

No se modifica backend, frontend ni Compose desde este paquete; no se despliega Docker. El operador proporciona URL, acceso DB y autorización. La creación del rol requiere intervención del DBA en un PostgreSQL **ya iniciado**.

## Herramientas verificadas

JMeter **5.6.3** instalado en `C:\apache-jmeter-5.6.3\apache-jmeter-5.6.3`; `--version` comprobado. Java `OpenJDK 25`, `Temurin-25+36-LTS` (64 bits), ejecutable bajo `C:\Program Files\Eclipse Adoptium\jdk-25.0.0.36-hotspot`. El `JAVA_HOME` original apuntaba al Java de Unity: el lanzador selecciona Temurin25 explícitamente, sin cambiar la configuración global.

**Incompatibilidad encontrada y resuelta sin alterar la instalación:** Groovy **3.0.20** incluido en JMeter5.6.3 arroja `Unsupported class file major version 69` al analizar Java25. Que `--version` funcione NO prueba compatibilidad de JSR223/Groovy. Los planes finales usan aserciones nativas y BeanShell para leer variables de entorno y comprobar JDBC; no contienen Groovy. Carga técnica con cero hilos de trabajo validó ambos árboles; después se verifica con Smoke real. Persisten avisos de deprecación `sun.misc.Unsafe`/escaneo de plugins: no son resultados de rendimiento ni prueba de compatibilidad futura. BeanShell no es recomendable para carga alta; el máximo aquí es cuatro consultas/s nominales.

Controlador **pgJDBC42.7.14**, descargado del [sitio oficial](https://jdbc.postgresql.org/download/), Java8+ según el proveedor. Archivo local no versionado en `lib`; SHA256 observado:

```text
73914527305A40CCE504B0D3D90B23CAF565136912D607AE8AE7C5895512332C
```

Reinstalación opcional desde la raíz del workspace (la carpeta que contiene `soc-lite`; PowerShell):

```powershell
New-Item -ItemType Directory -Force soc-lite/performance/lib | Out-Null
Invoke-WebRequest https://jdbc.postgresql.org/download/postgresql-42.7.14.jar -OutFile soc-lite/performance/lib/postgresql-42.7.14.jar
Get-FileHash soc-lite/performance/lib/postgresql-42.7.14.jar -Algorithm SHA256
```

El hash registra la descarga usada; no sustituye una firma independiente. No se descargó otra distribución JMeter ni otro JDK.

## Consultas y aserciones

| Plan / etiqueta | Operación | Aserciones |
|---|---|---|
| HTTP_ML_dataset | `/api/v1/access/models/dataset?scope=demo&days=90` | HTTP200, JSON válido, `scope` solicitado y `total_events` numérico |
| HTTP_ML_runs | `/api/v1/access/models/runs` | HTTP200 y array JSON (vacío admitido) |
| HTTP_ML_methodology | `/api/v1/access/models/methodology` | HTTP200, objeto JSON no vacío, versión de atributos esperada y3 fichas de modelo |
| JDBC_ML_runs | Últimas40 filas por id: id, fecha, estado, origen y algoritmo | Código200, ResultSet presente, ≤40 filas |
| JDBC_access_period | Accesos en `[period_start, period_end)` UTC, orden fecha/id, LIMIT100 | Código200, ResultSet presente, ≤100 filas |

Tres rutas HTTP con igual frecuencia por ciclo; JDBC alterna dos consultas (50/50 aproximado). Una interrupción al terminar la duración puede dejar un ciclo incompleto. JDBC no descarga artefactos, cuentas, IP ni notas. La consulta de accesos es por período fijo **externo**, no una ventana móvil; conserva iguales límites entre escalones. Un ResultSet vacío es correcto funcionalmente, pero no demuestra rendimiento con datos representativos. Estas consultas JDBC no reproducen todo el trabajo del endpoint de entrenamiento/EDA ni sus filtros de datos sintéticos. En la demostración medida el endpoint `scope=demo&days=90` devuelve el conjunto fijo de1200 eventos de100 días (enero–abril2025); no equivale a filtrar90 días operativos. La consulta JDBC lee7 filas `demo-vpn` de noviembre2026 en otra tabla/población, no1200 eventos de entrenamiento.

Todos los samples tienen aserción de duración **≤5000ms**: es un presupuesto diagnóstico provisional, NO un SLO validado por usuarios. HTTP sin redirecciones, keep-alive activo, conexión3000ms, respuesta10000ms. PostgreSQL: statement_timeout5s, lock_timeout1s, conexión3s, socket10s; JDBC poolMax0 (pool individual por hilo), autocommit, READ_COMMITTED. La duración JDBC incluye obtener conexión, ejecutar y procesar el ResultSet; no es tiempo puro del servidor. Se retienen tiempos de conexión en el JTL.

Antes del plan JDBC, una conexión fuera de las métricas objetivo comprueba usuario efectivo, `default_transaction_read_only=on` y ausencia de DML sobre tablas del esquema `soclite`. El token HTTP se obtiene una vez fuera de carga y debe permanecer vigente toda la ejecución.

## Escenarios cerrados y progresión conservadora

| Escenario | Hilos | Ramp-up s | Duración configurada s | Pausa antes de cada consulta ms | Máximo nominal consultas/s |
|---|---:|---:|---:|---:|---:|
| Smoke (diagnóstico, no línea base) |1|1|6|1000|1|
| Warmup (excluir del informe) |1|2|20|1000|1|
| Baseline |1|5|30|1000|1|
| Step1 |2|10|45|1000|2|
| Step2 |4|15|60|1000|4|

**Justificación:** una consola con consultas humanas se aproxima primero con un lector; duplicar a2 y4 permite observar tendencia sin presionar un host compartido de RAM limitada. Ramp-up evita ráfagas de conexiones. La duración incluye ramp-up (no se suma) y una consulta en curso puede terminar después del límite. Los ciclos son cerrados: la tasa lograda disminuye si el servicio se vuelve lento; NO representan una llegada abierta ni capacidad máxima. El timer se aplica a **cada sample**, no a cada ciclo. El throughput observado no debe confundirse con el máximo nominal ni interpretarse como saturación.

Duraciones cortas acordadas para verificación local, no para percentiles estables. Con1 hilo y3 endpoints habrá aproximadamente10 samples/ruta en Baseline; por tanto p99 suele coincidir con el máximo. Reportar n y no inferir diferencias estadísticamente significativas. Para un estudio posterior: al menos tres repeticiones independientes por escenario, varios minutos estables, volumen operativo representativo y generador separado. La propuesta de ampliación no constituye evidencia ejecutada.

Ejecutar **secuencialmente**, nunca HTTP y JDBC juntos, sin entrenamientos, importaciones, rebuilds o pruebas funcionales concurrentes. Mantener mismo snapshot de DB/configuración entre escalones; registrar cualquier cambio. Inspeccionar host/servicio después de cada escenario. No avanzar si hay cualquier error/aserción, p95>5000ms, RAM libre<750MB, swapping/OOM/reinicio o CPU sostenida>80% durante10s. Los umbrales de recursos son guardas del operador, no monitorización automática del script; usar Task Manager o telemetría del entorno autorizado. Si no puede verificarse estabilidad, detener y registrar como pendiente. Step2 requiere confirmación explícita `-AllowStep2`. Un fallo detiene ese hilo; el script detecta fallos o ausencia de samples y no autoriza progresión. Registrar el tramo incompleto, no rellenarlo con ceros.

## Credenciales externas y rol mínimo

1. Copiar [configuración de ejemplo](<config.example.json>) a `performance/local/config.json` (directorio ignorado por [.gitignore](<.gitignore>)). Ajustar origen HTTP, DB/rol, período y contraseña **sólo allí**. No incluir credenciales en URL JDBC; el lanzador sólo admite los campos de usuario/contraseña separados. Mantener el directorio local con ACL del operador; `.gitignore` no cifra ni protege otros usuarios del equipo.
2. DBA: ejecutar [rol idempotente sin contraseña](<sql/readonly-role.sql>) en la DB destino y establecer contraseña con `psql \password soclite_perf_ro` fuera de archivos versionados. Para la demostración Docker ya iniciada existe [provisionador opcional](<scripts/bootstrap-local.py>); genera contraseña aleatoria, envía SQL por stdin, se niega a sobrescribir una configuración local existente y NO inicia/despliega contenedores.
3. Ejecutar [verificación de permisos](<sql/verify-readonly.sql>) **con un login real del rol**, no sólo `SET ROLE` (este último no recarga los defaults de sesión). Deben ser falsos INSERT/UPDATE/DELETE/TRUNCATE/UPDATE por columna en las tablas, sin roles elevados ni membresías. El plan también comprueba la sesión real.
4. El rol sólo recibe SELECT por columna en dos tablas y USAGE del esquema; no permisos de secuencias, artefactos ni tablas futuras. `default_transaction_read_only` es defensa adicional, **no sustituto** de autorización. PostgreSQL no permite DENY: revisar privilegios de PUBLIC, membresías, funciones SECURITY DEFINER y propietarios. En este entorno TEMP se hereda de PUBLIC; no se revocó globalmente para no modificar comportamiento ajeno. Esto permite objetos temporales, no DML en tablas de negocio. No se afirma un sandbox absoluto de toda función del servidor. Si el rol dedicado ya existía con otros privilegios, el DBA debe retirarlos antes de probar; el SQL no revoca silenciosamente accesos preexistentes.
5. El token HTTP se inyecta mediante `SOC_PERF_HTTP_TOKEN` en memoria del proceso, nunca en JMX, argumentos `-J`, archivos ni logs. Recomendado usuario dedicado con `access:read`. Si se usa admin de demostración, anotarlo: no equivale a validar RBAC mínimo HTTP. Login fuera de carga puede escribir auditoría/sesión; los samples medidos son sólo GET. El middleware existente también escribe `audit_log` al completar cada GET autenticado: se mide ese coste end-to-end, sin deshabilitarlo. Por ello se conserva el snapshot de las tablas de negocio consultadas, no se afirma inmutabilidad de toda la DB. Sin renovación de token bajo carga.

Los scripts no guardan respuestas, headers ni datos del sampler. JTL guarda etiqueta, estado, elapsed, bytes, conexión y URL sin token. Revisar manualmente logs antes de compartir; nunca activar DEBUG de HTTP ni responseDataOnError. `results/raw` y JAR están ignorados. Compartir sólo evidencia revisada sin secretos. Borrar tokens del entorno al terminar; cerrar sesión si el flujo autorizado lo permite.

## Ejecución reproducible (PowerShell)

Desde raíz de workspace; reemplazar rutas de herramientas si difieren. Python3 stdlib basta para generar y resumir. Los JMX ya están incluidos: no es obligatorio regenerarlos.

```powershell
python soc-lite/performance/scripts/build_plans.py
# Tras configuración local/rol y señal de servicio listo:
# Obtener token con el flujo OAuth2 del entorno, sólo en memoria.
# Ejemplo sin contraseña en comando: solicitarla como SecureString y usar su API aprobada.
$env:SOC_PERF_HTTP_TOKEN = '<token obtenido en memoria por el operador>'
$runner = 'soc-lite/performance/scripts/run-jmeter.ps1'
& $runner -Target Http -Stage Smoke -RunNote 'snapshot/origen/CPU-RAM/versión y condiciones reales'
& $runner -Target Http -Stage Warmup -RunNote 'calentamiento excluido'
& $runner -Target Http -Stage Baseline -RunNote 'mismo snapshot, sin entrenamiento concurrente'
& $runner -Target Http -Stage Step1 -RunNote 'mismo snapshot, guardas revisadas'
& $runner -Target Http -Stage Step2 -AllowStep2 -RunNote 'mismo snapshot, guardas revisadas'
Remove-Item Env:SOC_PERF_HTTP_TOKEN
# Después, repetir secuencia con -Target Jdbc (token no necesario).
```

Si la política de firma local bloquea scripts no firmados, usar un proceso explícito **sólo para el script confiable revisado** sin alterar la política global:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File soc-lite/performance/scripts/run-jmeter.ps1 -Target Jdbc -Stage Baseline -RunNote 'condiciones reales'
```

Cada ejecución imprime `RESULT_DIR`, con metadata, JTL y log. El script limita heap JMeter a128–384MiB + metaspace192MiB; no es un límite total de RSS. Devuelve error si JMeter falla, no hay samples objetivo o hay samples fallidos (JMeter por sí solo suele salir0 incluso con errores).

Resumir directorios medidos, **no** incluir validación0 hilos, Smoke ni Warmup:

```powershell
python soc-lite/performance/scripts/summarize.py soc-lite/performance/results/raw/<id-baseline> soc-lite/performance/results/raw/<id-step1> --output soc-lite/performance/results/evidence
```

[Generador](<scripts/build_plans.py>), [lanzador](<scripts/run-jmeter.ps1>) y [resumidor](<scripts/summarize.py>) quedan versionados. Para usar los planes directamente, pasar propiedades no secretas (`threads`, `rampup`, `duration`, `host`, `port`, `protocol`, `api_prefix`, `scope`, `days`, `period_start`, `period_end`), `-Juser.classpath=<ruta-JAR>` para JDBC y las variables `SOC_PERF_*` del entorno definidas en el plan. No agregar listeners GUI al proceso de medición.

## Métricas y evidencia

El resumidor excluye `PRECHECK_*` y agrupa por etiqueta y TOTAL. Incluye **todas** las consultas objetivo, también las fallidas:

- `samples`: número de consultas terminadas (conteo).
- `error_pct`:100×fallos/samples, **%**; fallos de red, HTTP/SQL o aserciones cuentan como error.
- `throughput_samples_s`:samples/(última finalización−primer inicio), **muestras/s** (solicitudes/s para HTTP, consultas SQL/s para JDBC). Usa la ventana de cada etiqueta; TOTAL usa ventana de todas. Incluye pausas entre samples y ramp-up, excluye pausa previa al primero: no es una tasa estable ni suma exacta de tasas por etiqueta.
- `p95_ms`, `p99_ms`: percentil de `elapsed`, **ms**, método rango más próximo `ceil(p×n)`; sin interpolación ni IC. Incluye conexión/procesamiento del cliente según sampler, no timer antes de muestrear.

Conservar escenario/hilos/ramp/duración, unidades, hora UTC, plan SHA256, versión JMeter/JDK/controlador, snapshot/volumen/fechas, topología, recursos y concurrencia. La metadata registra memoria libre inicial, NO monitorea todo el intervalo. Los archivos JTL conservan tiempo Unix en ms. No reportar percentiles del PRECHECK ni convertir un cero de muestras en0% de error.
