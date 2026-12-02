FROM node:20-alpine AS frontend
WORKDIR /frontend
ENV VITE_API_URL=/api/v1
COPY frontend/package.json frontend/pnpm-lock.yaml frontend/pnpm-workspace.yaml ./
RUN npm install --global pnpm@10.32.1 && pnpm install --frozen-lockfile
COPY frontend/ .
RUN npm run build

FROM python:3.12-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1 OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1
RUN apt-get update && apt-get install -y --no-install-recommends libpq5 ca-certificates \
    && rm -rf /var/lib/apt/lists/* && useradd -m -u 10001 soclite
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/app app
COPY backend/datasets datasets
COPY db db
COPY deploy/render/start.py start.py
COPY performance/http-ml-queries.jmx performance/jdbc-readonly-queries.jmx /opt/soc-lite/jmeter/
COPY performance/results/evidence /opt/soc-lite/jmeter/results/evidence
COPY --from=frontend /frontend/dist web
RUN mkdir -p storage/reports && chown -R soclite:soclite storage
USER soclite
CMD ["python", "start.py"]
