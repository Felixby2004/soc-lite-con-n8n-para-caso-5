FROM python:3.12-slim
WORKDIR /workspace
COPY backend/requirements-ml.txt backend/requirements-ml.txt
COPY streamlit_engine/requirements.txt streamlit_engine/requirements.txt
RUN pip install --no-cache-dir -r streamlit_engine/requirements.txt
COPY backend/app backend/app
COPY streamlit_engine streamlit_engine
COPY docs/evidencias/comparacion-final.json docs/evidencias/comparacion-final.json
COPY data/synthetic-auth-v2.csv data/synthetic-auth-v2.csv
RUN useradd -m -u 10001 soclite
USER soclite
ENV OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 PYTHONUNBUFFERED=1
EXPOSE 8501
CMD ["streamlit", "run", "streamlit_engine/app.py", "--server.address=0.0.0.0", "--server.headless=true", "--browser.gatherUsageStats=false"]
