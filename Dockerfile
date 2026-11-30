FROM python:3.13-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

COPY requirements.txt requirements.lock.txt ./

RUN pip install --no-cache-dir -r requirements.lock.txt -r requirements.txt && pip check

COPY app.py index.html foundation.txt ./

RUN useradd --create-home --uid 1000 brsccs \
    && mkdir -p /app/state \
    && chown -R brsccs:brsccs /app

USER brsccs

ENV BRSCCS_STATE=/app/state

EXPOSE 8000

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
