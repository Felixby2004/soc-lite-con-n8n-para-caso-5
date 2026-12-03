# Cyber Soft · Frontend

SPA en **React 18 + TypeScript + Vite + TailwindCSS** que consume la API v1 del backend.
Documentación de arquitectura y decisiones: [`docs/04-frontend.md`](../docs/04-frontend.md).

---

## Requisitos

- Node.js ≥ 18.18 (probado con 20 y 24)
- pnpm ≥ 8 (o npm)

## Instalación y arranque

```bash
cd frontend
pnpm install            # o: npm install
cp .env.example .env    # ajustar VITE_API_URL si el backend no está en el proxy
pnpm dev                # http://localhost:5173
```

El servidor de desarrollo aplica **proxy** de `/api` hacia `http://localhost:8000`, por lo
que no hay problemas de CORS en local.

## Scripts

| Comando | Descripción |
|---|---|
| `pnpm dev` | Servidor de desarrollo con HMR |
| `pnpm build` | Comprobación de tipos (`tsc -b`) + build de producción en `dist/` |
| `pnpm preview` | Sirve el build de producción localmente |
| `pnpm typecheck` | Sólo comprobación de tipos, sin emitir |
| `pnpm test` | Tests unitarios con Node Test Runner y TypeScript instalado (sin servicio ni datos sintéticos de métricas) |

## Variables de entorno

| Variable | Por defecto | Descripción |
|---|---|---|
| `VITE_API_URL` | `/api/v1` | URL base de la API. Relativa en producción (tras el proxy inverso); absoluta en desarrollo si no se usa el proxy |
| `VITE_APP_NAME` | `Cyber Soft` | Nombre mostrado en la interfaz |

## Mapa de rutas

| Ruta | Página | Permiso mínimo |
|---|---|---|
| `/login` | Inicio de sesión | público |
| `/` | Dashboard de KPIs | `dashboard:read` |
| `/alerts` | Listado de alertas | `alerts:read` |
| `/alerts/:id` | Detalle con triaje LLM, IOCs y timeline | `alerts:read` |
| `/incidents` | Incidentes | `incidents:read` |
| `/incidents/:id` | Detalle y acciones de respuesta | `incidents:read` |
| `/triage` | Estadísticas y precisión del triaje | `triage:read` |
| `/reports` | Generación y descarga de reportes | `reports:read` |
| `/audit` | Bitácora de auditoría | `audit:read` |
| `/users` | Usuarios | `users:read` |
| `/roles` | Roles y matriz de permisos | `roles:read` |
| `/forbidden` | Acceso denegado | autenticado |

## Credenciales de demostración

| Usuario | Contraseña | Rol | Qué demuestra |
|---|---|---|---|
| `admin` | `Admin123!` | Administrador | Todo el sistema, usuarios y roles |
| `soc_manager` | `Manager123!` | Jefe de SOC | Reportes gerenciales, incidentes |
| `analista1` | `Analyst123!` | Analista SOC | Triaje, feedback, gestión de alertas |
| `auditor1` | `Audit123!` | Auditor | Bitácora y reportes de auditoría (sólo lectura) |
| `visor1` | `Viewer123!` | Consulta | Dashboard de sólo lectura — **el RBAC se hace visible** |

## Estructura

```
frontend/
├── src/
│   ├── api/            Cliente HTTP + un módulo por recurso (contrato §1-§8)
│   │   ├── client.ts   Axios, interceptores, refresh de token, descarga de blobs
│   │   ├── queryClient.ts  QueryClient + claves de caché centralizadas
│   │   └── auth|users|roles|alerts|triage|incidents|dashboard|reports|audit.ts
│   ├── components/     KpiCard, DataTable, Badges, Modal, FilterBar, ExportMenu,
│   │                   DateRangePicker, States, Toast, PermissionGate, Layout
│   ├── context/        AuthContext (sesión, permisos efectivos, hooks RBAC)
│   ├── pages/          Login, Dashboard, Alerts, AlertDetail, Incidents,
│   │                   IncidentDetail, TriageStats, Reports, AuditLog, Users, Roles
│   ├── types/          Enums y DTOs espejo del contrato de API
│   └── utils/          format.ts (formateo es-CL) y errors.ts (normalización de errores)
├── Dockerfile          Build multi-stage → nginx
└── nginx.conf          Servidor interno (SPA fallback + caché de assets)
```

## Laboratorio de modelos del Caso 05

En **Monitoreo de accesos → Modelos** se conserva el módulo de revisión humana, alertas e inferencia. El LLM/Langflow apoya el triaje: no entrena los clasificadores. El frontend consulta la API autenticada existente, sin métricas precargadas ni simulaciones locales de resultados.

- `GET /access/models/methodology`: diagrama entrada → transformación → evidencia y fichas M1 (logística), M2 (árbol), M3 (bosque), con inicio, búsqueda, fijos, parada y justificación publicados por el motor.
- `GET /access/models/dataset`: EDA, fuentes, período, balance, etiquetas ausentes, duplicados excluidos, cobertura y huellas. La cobertura de entrenamiento no se presenta como cobertura de toda la ingesta.
- `POST /access/models/runs`: configuración con semilla, ensayos y tiempo máximo por búsqueda. El presupuesto inicial es 42 / 8 / 120 s, editable dentro del contrato. Se bloquean envíos mientras haya una ejecución activa; la API sigue siendo la autoridad contra duplicación.
- `GET /access/models/runs` y `GET /access/models/runs/{id}`: tabla con filtros combinables por modelo, origen y estado; seguimiento de AP interna, parámetros reales, tiempos, parada, convergencia y comprobación de recarga del artefacto.
- Las coordenadas paralelas sólo aparecen con ≥10 ensayos completados de **la misma búsqueda** y ≥2 parámetros numéricos comunes. Siempre existe una tabla accesible con valores originales.
- Un resultado con `evaluation_stage=validation` es de **validación**, no de prueba. Los resultados heredados sin esa marca se rotulan como prueba histórica ya expuesta y no se reinterpretan como validación.
- `POST /access/models/compare-final`: acción explícita con confirmación y una ejecución completada por modelo. El servidor exige congelación, mismo origen y huellas, y rechaza cohortes incompatibles. La comparación no ajusta modelos ni umbrales. La prueba ya abierta permanece consultable en cada detalle (`final_evaluation`).
- Matrices y métricas distinguen validación de prueba final y operativo de sintético. «Sin base» nunca equivale a cero. Se muestra FPR como FP/(FP+VN), sin inventar denominadores.
- La comparación exporta CSV en español con IDs de ejecución, procedencia y SHA-256. Las curvas exportan SVG vectorial autocontenido con título, ejes, leyenda, origen y runs visibles. Se mantienen las exportaciones del backend.

### Temas y accesibilidad

Selector **Claro / Oscuro** visible en login y barra superior. La primera visita respeta `prefers-color-scheme`; una elección explícita se guarda en `localStorage['soclite-theme']`. Sin acceso al almacenamiento, funciona en memoria. Mientras no exista preferencia guardada, sigue los cambios del sistema.

Tokens de color globales evitan reemplazar o romper los componentes del triaje. Consola responsive, tablas con desplazamiento local, foco visible, etiquetas nativas, estados de error/carga/vacío y alternativas tabulares para gráficos. Se respeta `prefers-reduced-motion`. El estado no depende sólo del color.

### Verificación reproducible

```bash
pnpm install --frozen-lockfile
pnpm test
pnpm typecheck
pnpm build
```

Los tests cubren preferencia del sistema/persistencia/almacenamiento bloqueado, métricas sin evidencia, FPR y filtros combinados. La revisión visual de escritorio y móvil debe ejecutarse sobre el entorno real autorizado con ambos temas; compilar no demuestra por sí solo contraste ni acceso completo a los datos.

## Doctor de problemas

| Síntoma | Causa probable | Solución |
|---|---|---|
| 401 en bucle | `SECRET_KEY` distinta entre reinicios del backend | Fijar `SECRET_KEY` en `.env` |
| CORS bloqueado | `VITE_API_URL` absoluta sin CORS configurado | Usar la ruta relativa `/api/v1` con proxy |
| Menús vacíos | El usuario no tiene permisos (RBAC) | Iniciar sesión con `admin` para ver todo |
| Gráficos sin datos | Base de datos sin alertas | `SELECT soclite.generate_synthetic_alerts(5000, 30);` |
