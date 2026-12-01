# Caso 05 · Protocolo y reproducción del experimento

## Documentos revisados y alcance

Se leyó íntegramente el texto y las tablas de los tres documentos aportados. Ninguno contiene imágenes incrustadas.

- **PromptMejorado** define la ampliación de Monitoreo de accesos → Modelos.
- **Caso05** define el problema de cuentas comprometidas, VPN/geolocalización y falsos positivos.
- **P01** es una referencia de diseño experimental temporal; su tema es dengue. No se incorporan datos epidemiológicos ni se trasladan sus métricas de regresión al clasificador de accesos.

La aplicación existente usa FastAPI, React/TypeScript y PostgreSQL. El trabajador Python entrena los clasificadores. LangChain/Ollama apoya el triaje y la explicación: **no entrena M1–M3**. La inspección inicial no encontró código ni configuración de Langflow; no se afirma que exista una integración que no está en el repositorio. Se conserva el flujo de triaje presente.

## Gráfico metodológico

![Protocolo experimental](figuras/metodologia.svg)

Versión vectorial editable: [metodologia.svg](figuras/metodologia.svg). La interfaz muestra el mismo recorrido con datos y estados de la API.

1. **EDA y depuración:** identificar procedencia, fechas, clases, revisados/sin etiqueta y cobertura. No confundir una señal inactiva con un atributo ausente.
2. **Preprocesamiento:** días UTC, atributos disponibles al ocurrir el acceso, sin identidad, nota de revisión ni puntaje heurístico agregado como entradas. Cualquier transformación aprendida se ajusta sólo al entrenamiento del pliegue.
3. **Entrenamiento:** 70 % de días para desarrollo; ventana temporal expansiva, cinco pliegues externos y tres internos cuando haya días y ambas clases suficientes. Optuna TPE maximiza Average Precision interna, no exactitud ni puntuación de prueba.
4. **Evaluación y selección:** 15 % de días para fijar el umbral por F1. Se conservan sensibilidad y falsos positivos para interpretar el compromiso. Los modelos y umbrales quedan congelados antes de abrir el 15 % de prueba final.
5. **Prueba final:** una apertura explícita compara M1, M2, M3 y reglas en exactamente los mismos accesos. Identificar huella, IDs de ejecución y procedencia en toda exportación.

## ¿Qué parámetros se recomiendan y por qué?

| Modelo | Referencia inicial | Búsqueda y parámetros fijos | Justificación |
|---|---|---|---|
| M1 · Regresión logística | `C=1`, `solver=liblinear`, `max_iter=600` | `C` logarítmico 0.015–40; `class_weight=None` o `balanced`; semilla 42 | Línea base supervisada interpretable. Regularización controla sobreajuste; ponderación explora desbalance. Registrar convergencia y límite de iteraciones. |
| M2 · Árbol de decisión | profundidad 5, mínimo por hoja 5, `gini` | profundidad 2–9; mínimo por hoja 2–20; `gini`/`entropy`; ponderación sin/balanceada; semilla 42 | Captura interacciones con reglas inspeccionables. Profundidad y tamaño de hoja limitan crecimiento. |
| M3 · Bosque aleatorio | 200 árboles, profundidad 8, mínimo por hoja 4, `sqrt` | Árboles 100/200; profundidad 3–10; mínimo por hoja 2–12; `max_features=sqrt` o 0.75; ponderación sin/balanceada; `n_jobs=1`; semilla 42 | Promedia árboles para reducir varianza y modelar interacciones. Acotar tamaño y tiempo evita competir con la consola en un equipo local. |

Los rangos M1 y M2, `liblinear`, 600 iteraciones, semilla 42 y ocho ensayos por búsqueda se conservan del módulo previo. M3 y el control explícito de apertura final son nuevos. Los valores iniciales son referencias reproducibles, **no hiperparámetros óptimos universales**. Los seleccionados se registran por ejecución y búsqueda, no se sustituyen por la recomendación inicial.

Presupuesto de referencia: ocho ensayos **por búsqueda**, seis búsquedas por ejecución (cinco externas y una sobre desarrollo), hasta 48 ensayos y tres ajustes internos por ensayo, más los ajustes externos/finales. El presupuesto inicial es de 120 segundos por búsqueda (seis búsquedas, hasta aproximadamente 720 segundos de búsqueda por modelo, más los ajustes y persistencia). El tiempo real, el motivo de parada, la semilla, versiones, Python/plataforma, CPU e hilos y el límite de memoria cgroup (o ausencia de ese dato) se registran por ejecución. En este despliegue el trabajador tiene límite de 1 GiB y un hilo de ajuste; el backend tiene límite de 2 GiB. No se usa poda sin una métrica intermedia comparable. El bosque termina cada ajuste al construir su número de árboles; el límite de tiempo de búsqueda se comprueba entre ajustes, no equivale a un corte duro del proceso.

## Reproducción local

Requisitos: Docker Desktop Linux activo, Docker Compose con soporte de `!override` y puertos 8080, 5678 y 55432 disponibles. No es necesario instalar Python ni Node en el host para ejecutar la aplicación.

Desde `soc-lite`, en Windows PowerShell:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/deploy-demo.ps1
```

`ExecutionPolicy Bypass` se aplica sólo al proceso que ejecuta el script; no cambia la política global. El script conserva volúmenes, aplica las migraciones idempotentes y construye las imágenes.

- Aplicación: http://localhost:8080/access → **Modelos**.
- API/OpenAPI: http://localhost:8080/docs.
- n8n: http://localhost:5678; flujos importados, inactivos hasta configurar conectores reales.
- Cuenta local de demostración: `admin` / `Admin123!`.
- PostgreSQL para JDBC: `127.0.0.1:55432`; usar sólo el rol de lectura de los planes de rendimiento, no el propietario de la base.

### Recorrido de demostración

**Esta entrega ya contiene las ejecuciones #3 (M1), #4 (M2) y #5 (M3), con la prueba final abierta para esa cohorte.** Para consultar los resultados, selecciona esas tres ejecuciones y confirma la comparación: es una consulta idempotente. Puedes repetir entrenamientos y estudiar su validación, pero no abrir la misma prueba con una cohorte distinta. Para una nueva evaluación confirmatoria hace falta un conjunto final nuevo, no borrar el registro de exposición.

En una muestra todavía no expuesta, el recorrido completo es:

1. Iniciar sesión y elegir Monitoreo de accesos → Modelos.
2. Seleccionar **Demostración sintética** y revisar EDA, huella, cobertura y particiones.
3. Revisar las fichas de parámetros. Entrenar M1, después M2 y después M3, manteniendo origen, muestra y semilla iguales. La cola impide duplicación concurrente.
4. Inspeccionar cada ejecución: ensayos, parámetros elegidos, duración y validación. La ausencia de prueba final en este punto es intencional.
5. Seleccionar una ejecución congelada por algoritmo, confirmar la apertura final y comparar con reglas.
6. Consultar matrices/curvas y descargar exportaciones con IDs y procedencia.
7. Cambiar Claro/Oscuro y recargar; la preferencia se conserva. Comprobar también un ancho móvil.
8. Cambiar a **Operación revisada** para observar sus condiciones reales. Si faltan días/clases, recopilar y revisar accesos de VPN/AD; no rellenar esa evidencia con datos sintéticos.

### Comprobación operacional conservada

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/smoke-demo.ps1
```

Comprueba PostgreSQL, autenticación/renovación, rutas principales, triaje de demostración, exportación PDF/Word/Excel y RBAC. Los planes independientes HTTP y JDBC y sus mediciones están en `performance`.

### Detener sin borrar datos

```powershell
docker compose -f docker-compose.yml -f docker-compose.demo.yml stop
```

No usar `down -v` salvo que se desee eliminar expresamente la base y demás volúmenes.

## Interpretación y límites

- La muestra sintética de 1 200 eventos y 100 días comprueba el recorrido del software; no demuestra eficacia en una empresa.
- Los eventos operativos revisados pueden tener sesgo de selección: revisar sólo alertas reduce representatividad. Evaluar también accesos sin alerta y documentar el criterio humano.
- La disponibilidad de ubicación, dispositivo, tipo de red e historial limita las conclusiones. No se infiere precisión geográfica de una IP disponible.
- No hay conector real VPN/AD ni un conjunto operacional etiquetado suficiente aportado en estos documentos. Los resultados operativos se mantienen separados y pendientes donde falte evidencia.
- El despliegue local usa triaje **simulado**, sin servicios externos ni bloqueos de cuentas. No es una puesta en producción ni evidencia de rendimiento del LLM.
- Los resultados de JMeter describen ese equipo, muestra y carga; no extrapolar capacidad productiva. La prueba JDBC de lectura no mide el coste completo del backend ni de la auditoría HTTP.
- El artículo y su revisión en Turnitin son una etapa posterior; no se asegura cuartil ni indexación futura.

Las mediciones y los IDs concretos de esta entrega se documentan después de ejecutar las verificaciones, sin sustituirlos por cifras estimadas.
