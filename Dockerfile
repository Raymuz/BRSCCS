FROM python:3.13-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

COPY requirements.txt requirements.lock.txt ./

RUN pip install --no-cache-dir -r requirements.lock.txt -r requirements.txt && pip check

RUN apt-get update && apt-get install -y --no-install-recommends libreoffice-writer fonts-liberation && rm -rf /var/lib/apt/lists/*

COPY app.py bucket_sync.py report_engine.py intelligence_store.py icon_engine.py index.html foundation.txt technology_seed.json ./

RUN useradd --create-home --uid 1000 brsccs \
    && mkdir -p /app/state \
    && chown -R brsccs:brsccs /app

COPY --chown=brsccs:brsccs icon_seeds/ /app/icon_seeds/

USER brsccs

ENV BRSCCS_STATE=/app/state

EXPOSE 8000

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
