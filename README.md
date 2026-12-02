# SOC-Lite · Monitoreo de accesos y triaje SOC

## Ampliación de PromptMejorado · Caso 05

Consola de experimentos con temas claro/oscuro, EDA de procedencia y cobertura,
M1 (regresión logística), M2 (árbol) y M3 (bosque aleatorio), búsqueda Optuna
anidada temporal y apertura explícita de una cohorte final congelada.
Consulta el [protocolo, parametrización y reproducción](docs/11-experimento-caso05.md)
y los [planes HTTP/JDBC de JMeter](performance/README.md).
La [verificación local con resultados y exportaciones](docs/12-verificacion-local.md)
identifica las ejecuciones #3, #4 y #5 y sus límites.

Despliegue Windows desde esta carpeta:
`powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/deploy-demo.ps1`.
Aplicación: http://localhost:8080/access → **Modelos**.
Motor Streamlit: http://localhost:8501.
Usuario de demostración: `admin` / `Admin123!`.
La demo sintética valida el recorrido, no la eficacia operativa; el triaje LLM
se ejecuta simulado y no realiza bloqueos ni notificaciones externas.

El asistente de chat de SOC-Lite permite consultas por texto y dictado desde el
widget inferior derecho, con permiso de micrófono en un navegador compatible.
Sin clave, ofrece ayuda local sobre los módulos. Con `GEMINI_API_KEY` en el
entorno del backend, Google Gemini procesa los mensajes del chat.

### Datos del artículo y hosting

[synthetic-auth-v2.csv](data/synthetic-auth-v2.csv) contiene los 1 200 accesos
sintéticos, sus etiquetas, los 13 atributos y la partición temporal
(840 de desarrollo, 180 de validación, 180 de prueba).
Se regenera con `python scripts/export_synthetic_dataset.py`. La huella del
conjunto es `45a8da30c3df66687770fa45fd109d9b1aae429da47ad1563c35bdbfb8d84093`.
La muestra OpenSSH es independiente del conjunto de entrenamiento.

Streamlit reutiliza las funciones del motor web. Muestra los resultados del
artículo y permite entrenar en una sesión nueva con validación temporal.
Para ejecutarlo por separado, instala `streamlit_engine/requirements.txt` en
un entorno virtual y ejecuta `python -m streamlit run streamlit_engine/app.py`.
En Streamlit Community Cloud, selecciona `streamlit_engine/app.py` como
archivo de entrada y Python 3.12. Solo requiere los archivos del repositorio.

La web y PostgreSQL están definidos en [render.yaml](render.yaml) para el plan
gratuito de Render. Usa una base nueva para la demostración. Render genera
`CLOUD_ADMIN_PASSWORD` para el usuario `admin` y claves de servicio separadas.
El PostgreSQL gratuito de Render caduca a los 30 días. La demo alojada incluye
la web, la API y el trabajador de modelos en un solo servicio.

## Caso 5 · Monitoreo de accesos

Después de iniciar la demo, abre **Monitoreo de accesos** en
http://localhost:8080/access y elige **Cargar demostración**. La muestra incluye
un desplazamiento improbable, un acceso nocturno desde un dispositivo nuevo y
una conexión VPN de control. Puedes consultar la evidencia, abrir la alerta
asociada, simular un acceso sin guardarlo, etiquetar eventos revisados,
comparar umbrales y exportar la evaluación en PDF, Word o Excel.
En **Modelos** también puedes entrenar con Optuna, seguir los ensayos y
evaluar un acceso con el modelo guardado.
El [manual del Caso 5](docs/10-monitoreo-de-accesos.md) describe el puntaje,
el formato de ingesta y la actualización de bases de datos existentes.

## Despliegue local revisado

**Datos reales:** abrir http://localhost:8080/datasets para importar y analizar
2000 registros oficiales de OpenSSH publicados por Loghub. Incluye filtro de
procedencia, evidencia original y exportación JSON. Ver
[alcance y reproducción](docs/09-dataset-publico-real.md). El triaje IA sigue
simulado y el dashboard operativo general combina las fuentes cargadas.

Ejecutar `.\scripts\deploy-demo.ps1` con Docker Desktop iniciado.
Aplicación: http://localhost:8080 · API: http://localhost:8080/docs.
Acceso demo: `admin` / `Admin123!`.
Este modo usa triaje simulado y conserva los volúmenes existentes.
La [revisión inicial](docs/08-revision-caso05-despliegue.md) documenta el estado
del proyecto antes del módulo de monitoreo de accesos.

> **Caso de uso 1 (Crítico):** solución accesible para PYME / empresa mediana / organismo
> público que combina orquestación *low-code* (n8n) con enriquecimiento contextual y
> razonamiento LLM (LangChain + Ollama) para reducir la fatiga de alertas.
> Sustituye el MTTT de horas por minutos y habilita operación 24/7 sin personal nocturno.

[![Norma](https://img.shields.io/badge/ISO%2FIEC%2027001-2022-0f172a)](docs/01-arquitectura.md)
[![Marco](https://img.shields.io/badge/NIST%20CSF-2.0-06b6d4)](docs/01-arquitectura.md)
[![Licencia](https://img.shields.io/badge/licencia-uso%20interno-64748b)](#licencia)

---

## El problema en una frase

Los SOAR comerciales cuestan decenas de miles de dólares; las PYMEs sólo tienen SIEMs
open source que **generan** alertas pero no las **priorizan ni enriquecen**. El 70–90 %
son falsos positivos, así que las alertas críticas se pierden entre el ruido.

## La solución

```
Wazuh/OPNsense ──webhook──▶ n8n ──▶ LangChain + Ollama ──▶ PostgreSQL ──▶ Dashboard React
                            │                │                                │
                            │                └─ AbuseIPDB · VirusTotal · GeoIP │
                            │                   MITRE · memoria de FP         │
                            └──▶ Slack / Telegram / osTicket ◀────────────────┘
```

| Antes | Después |
|---|---|
| MTTT de 2–8 horas | **30 s – 5 min** |
| 100 % de alertas revisadas por un humano | **~12 %** escalan a humano |
| Sin cobertura nocturna | **24×7** |
| Tasa de falsos positivos desconocida | **medida y trazable** |

---

## Requisitos del sistema — cumplimiento

| Requisito obligatorio | Estado | Dónde |
|---|---|---|
| Stack tecnológico justificado (backend + frontend) | ✅ | [`docs/07-stack-tecnologico.md`](docs/07-stack-tecnologico.md) |
| PostgreSQL como base de datos principal | ✅ | [`db/schema.sql`](db/schema.sql) · [`docs/02-modelo-datos.md`](docs/02-modelo-datos.md) |
| Dashboard con métricas e indicadores | ✅ | [`backend/app/services/metrics_service.py`](backend/app/services/metrics_service.py) · `frontend/src/pages/Dashboard.tsx` |
| Reportes exportables en **PDF, Word y Excel** | ✅ | [`backend/app/services/report_service.py`](backend/app/services/report_service.py) |
| Módulo de usuarios, roles y perfiles (**RBAC**) | ✅ | [`backend/app/api/v1/routers/roles.py`](backend/app/api/v1/routers/roles.py) · 22 permisos / 5 roles |
| Bitácora de auditoría con **entrada/salida por módulo** (usuario, fecha, hora, acción) | ✅ | [`backend/app/middleware/audit_middleware.py`](backend/app/middleware/audit_middleware.py) · [`backend/app/services/audit_service.py`](backend/app/services/audit_service.py) |

---

## Arranque rápido

### Opción A — Docker Compose (recomendado)

```bash
git clone <repositorio> && cd soc-lite
cp .env.example .env          # ajustar SECRET_KEY, contraseñas y API keys
# Para HTTPS, colocar fullchain.pem y privkey.pem en deploy/certs/
docker compose up -d
docker compose exec ollama ollama pull llama3.1:8b

# Servicios:
#   Frontend   → https://localhost            (o http://localhost:5173 en dev)
#   API        → https://localhost/api/v1
#   OpenAPI    → https://localhost/docs (desarrollo)
#   n8n        → http://localhost:5678
```

### Opción B — Desarrollo local

```bash
# 1. Base de datos
createdb soclite
psql -U soclite -d soclite -f db/schema.sql
psql -U soclite -d soclite -f db/seed.sql
psql -X -v ON_ERROR_STOP=1 -U soclite -d soclite -f db/03-access-monitoring.sql
psql -X -v ON_ERROR_STOP=1 -U soclite -d soclite -f db/04-access-evaluation.sql
psql -X -v ON_ERROR_STOP=1 -U soclite -d soclite -f db/05-access-models.sql
psql -X -v ON_ERROR_STOP=1 -U soclite -d soclite -f db/06-audit-chain.sql
psql -X -v ON_ERROR_STOP=1 -U soclite -d soclite -f db/07-incident-code.sql
# Opcional: 5.000 alertas sintéticas para probar el dashboard
psql -U soclite -d soclite -c "SELECT soclite.generate_synthetic_alerts(5000, 30);"

# 2. Backend
cd backend && python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
# En otra terminal, desde backend, iniciar el trabajador de modelos
python -m app.services.access_ml_worker

# 3. Microservicio de triaje
cd ../langchain-service && pip install -r requirements.txt
ollama pull llama3.1:8b
uvicorn app.main:app --reload --port 8001

# 4. Frontend
cd ../frontend && pnpm install && pnpm dev
```

### Credenciales de demostración

| Usuario | Contraseña | Rol | Para demostrar |
|---|---|---|---|
| `admin` | `Admin123!` | Administrador | Usuarios, roles y configuración |
| `soc_manager` | `Manager123!` | Jefe de SOC | Reportes gerenciales e incidentes |
| `analista1` | `Analyst123!` | Analista SOC | Triaje, feedback y gestión de alertas |
| `auditor1` | `Audit123!` | Auditor | Bitácora y reportes de auditoría (sólo lectura) |
| `visor1` | `Viewer123!` | Consulta | Dashboard de sólo lectura (**RBAC visible**) |

> ⚠️ Cambiar todas las contraseñas y `SECRET_KEY` antes de cualquier uso real.

---

## Estructura del repositorio

```
soc-lite/
├── docker-compose.yml            Stack completo (8 servicios)
├── .env.example                  Plantilla de configuración (70+ variables)
├── deploy/nginx.conf             Proxy inverso, TLS y cabeceras de seguridad
│
├── db/
│   ├── schema.sql                Esquema PostgreSQL completo (12 tablas, 4 vistas, 8 enums)
│   ├── seed.sql                  Datos semilla realistas (usuarios, roles, alertas, bitácora)
│   └── synthetic_data.sql        Generador de 5.000+ alertas para pruebas de carga
│
├── backend/                      FastAPI + SQLAlchemy 2.0 async
│   ├── app/core/                 Config, seguridad JWT/bcrypt, contexto, errores, logging
│   ├── app/models/               ORM tipado
│   ├── app/schemas/              Contratos Pydantic v2
│   ├── app/api/v1/routers/       10 routers: auth, users, roles, alerts, triage,
│   │                             incidents, dashboard, reports, audit, health
│   ├── app/services/             Auditoría, triaje, métricas, reportes
│   ├── app/middleware/           Bitácora de acceso + cabeceras de seguridad
│   └── Dockerfile
│
├── langchain-service/            Agente LLM (FastAPI + LangChain + LangGraph)
│   ├── app/agents/triage_agent.py   Agente ReAct con salida estructurada
│   ├── app/tools/threat_intel.py    6 herramientas con caché Redis
│   ├── app/chains/prompts.py        Prompts versionados + few-shot
│   └── Dockerfile
│
├── frontend/                     React 18 + TypeScript + Vite + Tailwind
│   └── src/{api,components,pages,context,types}
│
├── n8n/                          Workflows importables (JSON)
│   ├── soc_lite_triage_workflow.json
│   ├── soc_lite_dedup_suppression_workflow.json
│   ├── soc_lite_sla_escalation_workflow.json
│   ├── soc_lite_metrics_aggregation_workflow.json
│   └── soc_lite_report_generation_workflow.json
│
└── docs/                         Documentación de arquitectura
    ├── 00-contrato-api.md        Contrato normativo de la API v1
    ├── 01-arquitectura.md        Componentes, capas, ADR, despliegue, riesgos
    ├── 02-modelo-datos.md        Diccionario de datos y datos semilla
    ├── 03-backend.md             Implementación del backend
    ├── 04-frontend.md            Implementación del frontend
    ├── 05-workflow-n8n.md        Flujo de nodos paso a paso
    ├── 06-datasets-publicos.md   Datasets abiertos reutilizables
    └── 07-stack-tecnologico.md   Justificación del stack
```

---

## Documentación

| Documento | Contenido |
|---|---|
| [Contrato de API](docs/00-contrato-api.md) | Endpoints, enums, envelopes y esquemas de error (normativo) |
| [Arquitectura](docs/01-arquitectura.md) | Problema, capas, componentes, ADR, topología, riesgos |
| [Modelo de datos](docs/02-modelo-datos.md) | 12 tablas, diccionario, inmutabilidad de la bitácora, semilla |
| [Backend](docs/03-backend.md) | RBAC, auditoría de doble capa, triaje, métricas, reportes |
| [Frontend](docs/04-frontend.md) | Estructura, estado, RBAC en UI, widgets y endpoints |
| [Workflows n8n](docs/05-workflow-n8n.md) | Los 10 nodos, entradas/salidas, reintentos, idempotencia |
| [Datasets públicos](docs/06-datasets-publicos.md) | Datasets de logs, TI, malware y evaluación de LLM |
| [Stack tecnológico](docs/07-stack-tecnologico.md) | Justificación de cada tecnología y su coste |

---

## Prueba de humo

```bash
# 1. Autenticarse
TOKEN=$(curl -s -X POST http://localhost:8000/api/v1/auth/login \
  -d "username=analista1&password=Analyst123!" | jq -r .access_token)

# 2. Simular una alerta de Wazuh
curl -s -X POST http://localhost:8000/api/v1/alerts/ingest \
  -H "X-Ingest-Key: $INGEST_API_KEY" -H "Content-Type: application/json" \
  -d '{"rule":{"id":"5710","level":10,"description":"Attempt to login using a non-existent user"},
       "agent":{"name":"WKS-CONTAB01"},"data":{"srcip":"203.0.113.44","dstip":"10.0.4.21"},
       "full_log":"sshd: Failed password for invalid user admin from 203.0.113.44",
       "timestamp":"2025-01-31T14:22:05Z"}' | jq

# 3. Consultar KPIs
curl -s http://localhost:8000/api/v1/dashboard/summary -H "Authorization: Bearer $TOKEN" | jq

# 4. Exportar reporte gerencial en Word
curl -s "http://localhost:8000/api/v1/reports/management?format=docx" \
  -H "Authorization: Bearer $TOKEN" -o reporte_gerencial.docx

# 5. Verificar que TODO quedó auditado
curl -s "http://localhost:8000/api/v1/audit/logs?page_size=10" \
  -H "Authorization: Bearer $TOKEN" | jq '.items[] | {occurred_at, username, module, action, result}'

# 6. Verificar la integridad de la cadena de hashes
curl -s http://localhost:8000/api/v1/audit/verify-chain -H "Authorization: Bearer $TOKEN" | jq
```

---

## Seguridad y cumplimiento

- **Sin exfiltración de datos:** `ALLOW_EXTERNAL_LLM=false` por defecto; inferencia con
  Ollama local; GeoIP con base MaxMind local. Sólo se consultan *indicadores* (IPs, hashes),
  nunca el log completo.
- **Bitácora inmutable:** reglas PostgreSQL que anulan `UPDATE`/`DELETE` + encadenamiento
  sha256 verificable con `GET /api/v1/audit/verify-chain`.
- **RBAC de mínimo privilegio:** 22 permisos granulares, 5 roles de sistema, matriz de
  permisos editable desde la interfaz, y ocultación de acciones en la UI.
- **Defensa en profundidad:** único puerto expuesto (443), TLS 1.2/1.3, HSTS, CSP,
  cabeceras de seguridad, límite de tasa en la ingesta, segmentación de redes.
- **Trazabilidad extremo a extremo:** el mismo `trace_id` correlaciona log del backend,
  triaje, bitácora y `X-Trace-Id` de la respuesta HTTP.

---

## Limitaciones conocidas y trabajo futuro

| Limitación | Mitigación actual | Trabajo futuro |
|---|---|---|
| Un modelo de 8B puede errar en casos ambiguos | `AUTO_CLOSE_FP_CONFIDENCE=0.90` + feedback humano + métrica de concordancia | Fine-tuning con el corpus de feedback acumulado |
| `audit_log` crece indefinidamente | Retención de 12 meses | Particionado declarativo por mes |
| Sin broker de tareas | Reportes síncronos + `BackgroundTasks` | Celery + Redis para reportes muy grandes |
| Prompt injection desde el log | Bloque delimitado; el agente sólo propone | Clasificador de inyección previo al prompt |
| Alertas descartadas por umbral de severidad | Umbral configurable | Modelo de *novelty detection* para lo descartado |

---

## Licencia

Uso interno. **Atención:** n8n se distribuye bajo *Sustainable Use License* (uso interno
libre; revisar términos si se redistribuye comercialmente). Ollama (MIT), LangChain (MIT),
FastAPI (MIT), PostgreSQL (PostgreSQL License), React (MIT).
