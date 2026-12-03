# Verificación del despliegue local · 18 de noviembre de 2026

## Acceso

- Aplicación: **http://localhost:8080/access → Modelos**.
- Usuario demo: `admin` · contraseña: `Admin123!`.
- API: http://localhost:8080/docs · n8n: http://localhost:5678.
- Sólo puertos loopback: aplicación 8080, administración n8n 5678 y PostgreSQL JDBC 55432. Los volúmenes previos se conservaron; no se borró la base.
- El entrenamiento de clasificadores usa scikit-learn real sobre una muestra **sintética**; el triaje LLM está **simulado**. No hay bloqueos ni notificaciones externas.

## Verificación posterior a la actualización del despliegue

Se corrigió el bloqueo en la interfaz cuando solo falta una clase en la prueba final. Con desarrollo y validación viables, se puede entrenar y conservar el modelo congelado. La evaluación final sigue requiriendo ambas clases.

- Se reconstruyeron las imágenes y se actualizaron los servicios locales sin recrear PostgreSQL. Pasaron 46 pruebas de backend, 7 de frontend y 2 del resumen de JMeter.
- En Chrome se comprobó el entrenamiento habilitado con la muestra sintética y el aviso de datos insuficientes para operación. La comparación #3/#4/#5 conservó la fecha de apertura y los 180 eventos. También se verificaron la descarga CSV y el tema oscuro en móvil.
- Los planes JMeter HTTP y JDBC se probaron de nuevo después del despliegue. Cada prueba corta completó cinco consultas objetivo y un prechequeo con cero errores. Los informes de carga descritos más abajo conservan sus seis escenarios y registros originales.

## Evidencia funcional realmente ejecutada

| Comprobación | Resultado |
|---|---|
| Construcción de imágenes de frontend y backend | Correcta, frontend TypeScript + Vite y backend Python 3.12 |
| Pruebas backend dentro de la imagen final | **45 aprobadas**, 20 advertencias de deprecación; 7,96 s |
| Pruebas unitarias frontend | **7 aprobadas**, 0 fallos |
| Chrome contra el despliegue HTTP real | Escritorio 1440×1050 y móvil 390×844; claro/oscuro sin desbordamiento horizontal |
| JavaScript y solicitudes API en la comprobación visual | 0 errores registrados |
| Preferencia de tema | Primera visita sigue sistema claro/oscuro; persiste tras recargar; selector operable con Enter |
| Entrenamiento desde la interfaz | M1 #3, M2 #4 y M3 #5 completados; **48 ensayos por ejecución** |
| Inferencia desde la interfaz | Un acceso de ejemplo evaluado con cada artefacto guardado; respuestas HTTP 200 |
| Prevención de duplicación | Un segundo entrenamiento concurrente recibió **HTTP 409** |
| Separación experimental | Cada entrenamiento terminó en validación, con prueba final todavía cerrada |
| Apertura final desde la interfaz | Cohorte #3/#4/#5, misma huella, 180 eventos y reglas de referencia |
| Idempotencia final | Repetir exactamente la cohorte conserva fecha de apertura y métricas |
| Descargas | CSV y figura SVG conjunta; PDF, Word y Excel para cada una de las tres ejecuciones |
| Validación de Office | Paquetes ZIP íntegros, Word con tablas/figura y huellas; Excel con métricas numéricas iguales a la API y dos gráficas editables |

La primera invocación directa de `pytest` no incluyó `/app` en la ruta de importación y trató de escribir la caché en una carpeta no escribible. Se corrigió la **invocación de prueba**, sin cambiar el servicio ni elevar el usuario del contenedor:

```powershell
docker exec -e OPENBLAS_NUM_THREADS=1 -e OMP_NUM_THREADS=1 soc-lite-backend python -m pytest -q -p no:cacheprovider -o asyncio_default_fixture_loop_scope=function
```

El registro inicial permanece en [backend-pytest.txt](evidencias/backend-pytest.txt); el resultado válido posterior está en [backend-pytest-final.txt](evidencias/backend-pytest-final.txt). Las advertencias restantes corresponden a librerías, no a fallos de las pruebas.

## Resultados de demostración — no evidencia operativa

Fuente `synthetic-auth-v2`: 1 200 eventos, 100 días, 900 esperados y 300 anómalos. Particiones por días UTC: 840 desarrollo, 180 validación y 180 prueba. La prueba abarca **27/03/2025–10/04/2025**, con 135 esperados y 45 anómalos.

La apertura ocurrió el **18/11/2026 a las 13:29:19, America/Lima**. La prueba no se utilizó para volver a ajustar hiperparámetros o umbrales.

| Método | Ejecución | AP | Precisión | Sensibilidad | F1 | Falsos positivos | Tiempo de entrenamiento |
|---|---:|---:|---:|---:|---:|---:|---:|
| M1 · Regresión logística | #3 | 57,59 % | 49,09 % | 60,00 % | 54,00 % | 20,74 % | 1,070 s |
| M2 · Árbol de decisión | #4 | 51,27 % | 63,41 % | 57,78 % | 60,47 % | 11,11 % | 1,211 s |
| M3 · Bosque aleatorio | #5 | 58,37 % | 47,76 % | 71,11 % | 57,14 % | 25,93 % | 35,703 s |
| Reglas Cyber Soft | Misma prueba | 72,31 % | 83,33 % | 66,67 % | 74,07 % | 4,44 % | No aplica |

AP significa Average Precision; la tasa de falsos positivos es FP/(FP+VN). Los tiempos corresponden al motor de entrenamiento, incluida persistencia de avances durante las búsquedas; la latencia total de UI/cola se registra por separado con las fechas de ejecución.

**Interpretación:** en esta muestra las reglas obtuvieron mejor AP y F1 que los tres candidatos. M3 tuvo mayor sensibilidad, a costa de más falsos positivos. No se afirma mejora de eficacia ni reducción de falsos positivos en producción. La siguiente etapa es conseguir accesos VPN/AD operativos revisados y un período final nuevo, no seguir ajustando mirando esta prueba.

### Parámetros elegidos, distintos de las referencias iniciales

Selección mediante AP interna en desarrollo; el umbral se fijó en validación antes de abrir la prueba:

| Ejecución | Hiperparámetros seleccionados | Umbral congelado |
|---|---|---:|
| M1 #3 | `C=4.829249193044341`, `class_weight=balanced`; fijos `solver=liblinear`, `max_iter=600` | 0.5655639702674558 |
| M2 #4 | `max_depth=7`, `min_samples_leaf=13`, `criterion=gini`, `class_weight=balanced` | 0.7200000000000001 |
| M3 #5 | `n_estimators=200`, `max_depth=6`, `min_samples_leaf=7`, `max_features=sqrt`, sin ponderación de clase; fijo `n_jobs=1` | 0.25935487821434394 |

Las tres ejecuciones usaron semilla 42, TPE y ocho ensayos por cada una de seis búsquedas. Todas terminaron por presupuesto de ensayos, no por agotamiento del tiempo. Los valores no son una recomendación universal: pertenecen únicamente a esta muestra sintética congelada.

Huella del conjunto:
`45a8da30c3df66687770fa45fd109d9b1aae429da47ad1563c35bdbfb8d84093`.

Huella de prueba:
`33e605be15b7af1149eb47621eeee388340baf68da8999cf8c2a513ba15fa65a`.

![Curvas con identificación de ejecuciones y procedencia](evidencias/prueba-final-demo-runs-3-4-5.png)

- [Tabla CSV conjunta](evidencias/comparacion-final-demo-runs-3-4-5.csv).
- [Figura vectorial exportada desde la interfaz](evidencias/prueba-final-demo-runs-3-4-5.svg).
- [Respuesta API final completa](evidencias/comparacion-final.json).
- [Comprobaciones visuales](evidencias/verificacion-navegador.json).
- [Recorrido de entrenamiento UI](evidencias/ejecuciones-ui.json).
- [Prueba de duplicación](evidencias/proteccion-duplicacion.json) y [reapertura idempotente](evidencias/idempotencia-final.json).
- [Manifiesto de nueve exportaciones](evidencias/exportaciones.json) y [validación de contenido](evidencias/validacion-exportaciones.json).
- [Dependencias Python efectivas de la imagen](evidencias/backend-dependencias.txt).

### Reportes de los modelos

| Ejecución | PDF | Word | Excel |
|---|---|---|---|
| M1 #3 | [PDF](evidencias/modelo-accesos-demo-run-3.pdf) | [Word](evidencias/modelo-accesos-demo-run-3.docx) | [Excel](evidencias/modelo-accesos-demo-run-3.xlsx) |
| M2 #4 | [PDF](evidencias/modelo-accesos-demo-run-4.pdf) | [Word](evidencias/modelo-accesos-demo-run-4.docx) | [Excel](evidencias/modelo-accesos-demo-run-4.xlsx) |
| M3 #5 | [PDF](evidencias/modelo-accesos-demo-run-5.pdf) | [Word](evidencias/modelo-accesos-demo-run-5.docx) | [Excel](evidencias/modelo-accesos-demo-run-5.xlsx) |

## Operación revisada y límites

La [consulta operacional](evidencias/eda-operacion.json) tiene **0 eventos operativos y 0 etiquetas** en 90 días. La interfaz informa que hacen falta accesos revisados de al menos 13 días UTC, con ambas clases también en cada partición y pliegue. Los siete accesos existentes de `demo-vpn` se excluyen de este origen; no se presentan como datos operativos.

El bosque #5 verificó la recarga JSON con inferencias iguales a las de scikit-learn, sobre validación. Por ejecución se guardan versión de atributos, parámetros elegidos, búsquedas, semilla, tiempos, convergencia y recursos; el trabajador dispone de un hilo y un límite cgroup de 1 GiB.

La inspección del repositorio no encontró Langflow. Se mantuvo la integración real existente de LangChain/Ollama y el flujo operativo de triaje, en modo simulado para este despliegue local.

## JMeter

Se ejecutaron seis escenarios secuenciales: **629 consultas objetivo, 0 errores** (307 HTTP y 322 JDBC). Se excluyeron los prechecks, el Smoke y los calentamientos. No hubo entrenamientos, compilaciones, exportaciones ni actividad de QA automatizada concurrentes; el equipo siguió siendo compartido y mantuvo navegadores del usuario abiertos.

| Plan | Escenario / hilos | Muestras | Error | Consultas/s observadas | p95 | p99 |
|---|---|---:|---:|---:|---:|---:|
| HTTP | Base / 1 | 27 | 0 % | 0,969 | 72 ms | 144 ms |
| HTTP | Escalón 1 / 2 | 79 | 0 % | 1,807 | 98 ms | 129 ms |
| HTTP | Escalón 2 / 4 | 201 | 0 % | 3,428 | 85 ms | 147 ms |
| JDBC | Base / 1 | 29 | 0 % | 1,009 | 22 ms | 165 ms |
| JDBC | Escalón 1 / 2 | 82 | 0 % | 1,871 | 18 ms | 168 ms |
| JDBC | Escalón 2 / 4 | 211 | 0 % | 3,594 | 16 ms | 74 ms |

Se usaron 1/2/4 hilos, ramp-up 5/10/15 s, duración 30/45/60 s y pausa de 1 s antes de cada consulta. Los percentiles son descriptivos: una sola repetición corta, pocas muestras por ruta, sin intervalos de confianza ni prueba de saturación. **No describen capacidad productiva.**

Los GET HTTP incluyen la escritura interna de auditoría del backend; no se deshabilitó ese coste. JDBC sí usa un rol dedicado con permisos SELECT por columna, sin DML en tablas de negocio; el login real verificó lectura por defecto y timeout de 5 s. La lectura JDBC se hizo sobre cinco ejecuciones y siete accesos sintéticos, no sobre 1 200 filas operativas.

- [Plan HTTP independiente](../performance/http-ml-queries.jmx).
- [Plan JDBC independiente](../performance/jdbc-readonly-queries.jmx).
- [Protocolo, credenciales externas y condiciones](../performance/README.md).
- [Resultados por escenario y consulta, evidencia JTL y límites](../performance/results/RESULTADOS.md).
- [Resumen CSV medido](../performance/results/evidence/summary.csv) y [metadata con huellas](../performance/results/evidence/summary.json).

## Reproducción

Consulta el [protocolo y la matriz de parametrización](11-experimento-caso05.md). Para revisar esta cohorte ya abierta, selecciona #3, #4 y #5 en **Comparación en prueba final**. Repetir la consulta de la misma cohorte es idempotente; la API impide abrir la misma prueba con una cohorte diferente.

Los scripts de navegador son herramientas de comprobación con Playwright y Chrome disponibles en este equipo; no son dependencias necesarias para servir la aplicación. No interceptan ni simulan respuestas de la API.
