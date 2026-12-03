# Cyber Soft · Monitoreo de accesos y triaje de alertas

Cyber Soft es el prototipo del Caso 05 para un centro de operaciones de seguridad. Reúne alertas e incidentes, registra accesos de VPN y Active Directory, y compara detectores de accesos anómalos. La interfaz ofrece tema claro y oscuro, español e inglés, y un asistente con escritura, dictado y lectura de respuestas en navegadores compatibles. La bitácora registra la actividad por usuario y encadena sus registros con SHA-256.

| Componente | Tecnología | Despliegue |
| --- | --- | --- |
| Interfaz y API | React, TypeScript, Vite y Python con FastAPI | Vercel Hobby |
| Datos operativos, auditoría y reportes | PostgreSQL | Supabase |
| Motor experimental | Python, scikit-learn, Optuna y Streamlit | Streamlit Community Cloud |
| Evidencia de rendimiento | Apache JMeter, casos HTTP y JDBC | Disponible en **Administración → Rendimiento JMeter** |

## Dataset y evidencia del artículo

- [synthetic-auth-v2.csv](data/synthetic-auth-v2.csv) reúne 1.200 accesos simulados y etiquetados. Incluye 13 atributos, una etiqueta esperada o anómala y una división cronológica de 840 registros de desarrollo, 180 de validación y 180 de prueba reservada.
- M1 es regresión logística, M2 es árbol de decisión y M3 es bosque aleatorio. El motor ajusta hiperparámetros con Optuna, define el umbral en validación y abre la prueba reservada mediante una acción separada. Consulta el [protocolo experimental](docs/11-experimento-caso05.md) y la [comparación final archivada](docs/evidencias/comparacion-final.json).
- La huella de los registros normalizados es `45a8da30c3df66687770fa45fd109d9b1aae429da47ad1563c35bdbfb8d84093`. PostgreSQL recibe una copia de las filas para la verificación del despliegue. El motor trabaja con la muestra sintética reproducible y permite descargar el CSV.
- La colección pública [Loghub OpenSSH](backend/datasets/loghub-openssh/SOURCE.md) sirve para demostrar la lectura y clasificación de registros en **Datos reales**. Los resultados del experimento del artículo corresponden a la muestra sintética.
- JMeter conserva los [planes y evidencias](performance/) de consultas HTTP a la API y lecturas JDBC a PostgreSQL. Los resultados del módulo corresponden a las ejecuciones registradas en el estudio. Para medir el rendimiento de la nube, realiza una ejecución nueva contra el entorno autorizado.

## Despliegue

Importa la rama `main` en ambos servicios. Puedes elegir con anticipación el nombre de cada proyecto para conocer sus dominios y configurar los enlaces. Al usar dominios distintos, actualiza las dos URLs con los valores definitivos.

### 1. Crear y poblar PostgreSQL en Supabase

En **SQL Editor → New query**, selecciona el rol `postgres`. En GitHub pulsa **Raw** para copiar cada archivo completo. Ejecuta los archivos en orden, cada uno en su propia consulta.

| Paso | Archivo | Resultado esperado |
| --- | --- | --- |
| 1. Crear el esquema | [supabase-init.sql](db/supabase-init.sql) | El mensaje `Esquema soclite listo` y las tablas `soclite.users` y `soclite.research_access_samples`. |
| 2. Poblar las tablas | [supabase-seed.sql](db/supabase-seed.sql) | `desarrollo: 840`, `validacion: 180`, `prueba: 180`, `total: 1200`. Este paso también carga roles, permisos, activos y alertas de demostración. |
| 3. Preparar los accesos | [supabase-credentials.sql](db/supabase-credentials.sql) | `postgres_password` para Vercel y `admin_password` para ingresar como `admin` a Cyber Soft. Si el paso solicita `pgcrypto`, actívalo en **Database → Extensions** y vuelve a ejecutarlo. |

Si ya ejecutaste la versión anterior, puedes repetir los pasos en el mismo proyecto. El poblamiento evita duplicados y conserva los registros existentes. En el paso 3 un valor `NULL` indica que esa contraseña ya existía y se conservó. Si necesitas recuperarla, vuelve a ejecutar el archivo completo cambiando únicamente los argumentos de la última línea. Usa `(true, false)` para generar otra contraseña de PostgreSQL o `(false, true)` para generar otra contraseña del administrador de la web. Actualiza Vercel si cambiaste la contraseña de PostgreSQL.

En **Connect**, selecciona **Session pooler**, copia su hostname y conserva el puerto `5432`. Usa `soclite_app.<PROJECT_REF>` como usuario. El modo de sesión conserva el `search_path` y admite las sentencias preparadas de asyncpg. [Conexión a PostgreSQL en Supabase](https://supabase.com/docs/guides/database/connecting-to-postgres)

Para regenerar los dos primeros archivos desde el esquema, las migraciones y el CSV, ejecuta `python scripts/build_supabase_sql.py`.

### 2. Publicar React y FastAPI en Vercel

1. En Vercel selecciona **Add New → Project** e importa este repositorio. Usa la raíz del repositorio como **Root Directory**, selecciona **FastAPI** como **Framework Preset** si se solicita y deja que el proyecto use su configuración versionada. [FastAPI en Vercel](https://vercel.com/docs/frameworks/backend/fastapi)
2. En **Environment Variables** configura las siguientes variables para **Production** antes de desplegar.

| Variable | Valor |
| --- | --- |
| `POSTGRES_HOST` | Host de **Session pooler** copiado de Supabase, por ejemplo `aws-0-<REGION>.pooler.supabase.com`. |
| `POSTGRES_PORT` | `5432` |
| `POSTGRES_DB` | `postgres` |
| `POSTGRES_USER` | `soclite_app.<PROJECT_REF>`, usando la referencia real del proyecto de Supabase. |
| `POSTGRES_PASSWORD` | Valor `postgres_password` devuelto por el SQL. |
| `POSTGRES_SSL` | `true` |
| `SECRET_KEY` | Secreto aleatorio de la API para firmar sesiones. |
| `INGEST_API_KEY` | Secreto aleatorio para autenticación de ingesta. |
| `INTERNAL_SERVICE_TOKEN` | Secreto aleatorio para autenticación interna. |
| `BASE_URL` | `https://<TU-PROYECTO>.vercel.app` |
| `FRONTEND_URL` | La misma URL pública de Vercel. |
| `STREAMLIT_ENGINE_URL` | `https://<TU-MOTOR>.streamlit.app` |

Genera un valor diferente para cada uno de los tres secretos de la API con `python -c "import secrets; print(secrets.token_urlsafe(48))"`. React y FastAPI comparten dominio y usan `/api/v1`. Las claves de conexión de Supabase van en Vercel, como variables privadas del servidor. El inicio de sesión del sitio utiliza el administrador creado por SQL.

3. Pulsa **Deploy**. Confirma que `https://<TU-PROYECTO>.vercel.app/api/v1/health/ready` devuelve `status: ok` y `components.database.status: ok`. Abre la web e ingresa con `admin` y el valor `admin_password` del paso 1. En **Monitoreo de accesos → Modelos** aparece **Abrir motor Streamlit**.
4. Opcionalmente, agrega `GEMINI_API_KEY` para el chat generativo. Sin ella, el asistente responde en español e inglés con su base de preguntas frecuentes. En la nube, el triaje utiliza las reglas locales cuando el servicio LangChain está ausente.

Vercel ejecuta FastAPI por solicitud. El flujo de entrenamiento en la nube se realiza en Streamlit y los experimentos interactivos pertenecen a su sesión. El historial web recoge ejecuciones guardadas por el modo local con trabajador. Los reportes generados desde la web en Vercel se guardan en Supabase para que las descargas sigan disponibles tras reinicios. [Límites de Vercel Functions](https://vercel.com/docs/functions/limitations)

### 3. Publicar el motor de Python en Streamlit Community Cloud

1. En [Streamlit Community Cloud](https://share.streamlit.io/) selecciona **Create app** y el mismo repositorio de GitHub. Usa la rama `main` y el archivo `streamlit_engine/app.py`.
2. En **Advanced settings** elige **Python 3.12**. En **Secrets** agrega este valor TOML con la URL de tu web.

```toml
SOC_LITE_WEB_URL = "https://<TU-PROYECTO>.vercel.app"
```

3. Pulsa **Deploy**. Copia la URL asignada, configúrala como `STREAMLIT_ENGINE_URL` en Vercel y vuelve a desplegar Vercel si cambiaste ese valor. [Despliegue de Streamlit Community Cloud](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/deploy) · [Configuración de Secrets](https://docs.streamlit.io/deploy/streamlit-community-cloud/deploy-your-app/secrets-management)
4. En Streamlit confirma el mensaje **Resultados verificados en la API de Cyber Soft**. La app consulta `/api/v1/access/models/published-comparison`, coteja la huella del dataset y verifica los conteos por partición de Supabase. El enlace **Abrir Cyber Soft** conduce al módulo de modelos en la web.

Streamlit usa la URL pública de FastAPI, sin credenciales de PostgreSQL ni claves de Supabase. El endpoint de investigación solo entrega evidencia sintética y conteos agregados. Si la API queda temporalmente inaccesible, Streamlit indica el fallo y muestra la evidencia incluida en GitHub.

## Ejecución local

Con Docker Compose, copia `.env.example` a `.env` y ejecuta desde la raíz.

```powershell
Copy-Item .env.example .env
docker compose -f docker-compose.yml -f docker-compose.demo.yml up -d --build
```

Abre la [web local](http://localhost:8080/) y usa `admin` / `Admin123!` para la base de demostración de Docker. El [motor local](http://localhost:8501/) abre el experimento y permite entrenar M1, M2 y M3.

Para ejecutar únicamente el motor desde la raíz, usa Python 3.12 en un entorno virtual.

```powershell
python -m pip install -r streamlit_engine/requirements.txt
python -m streamlit run streamlit_engine/app.py
```

Consulta también la [arquitectura](docs/01-arquitectura.md), el [modelo de datos](docs/02-modelo-datos.md), el [flujo de monitoreo](docs/10-monitoreo-de-accesos.md) y la [verificación local](docs/12-verificacion-local.md).
