FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# 以非 root 用户运行
RUN addgroup --system vault && adduser --system --ingroup vault vault

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app
COPY frontend ./frontend
COPY alembic ./alembic
COPY alembic.ini ./
COPY scripts/entrypoint.sh /entrypoint.sh

RUN chmod +x /entrypoint.sh && chown -R vault:vault /app

USER vault

EXPOSE 8000

ENTRYPOINT ["sh", "/entrypoint.sh"]
