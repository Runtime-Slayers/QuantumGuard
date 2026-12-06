FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

RUN useradd --create-home --shell /usr/sbin/nologin appuser

COPY pyproject.toml README.md ./
COPY quantumguard/ ./quantumguard/

RUN pip install --upgrade pip && pip install --no-cache-dir .

USER appuser

EXPOSE 7860

CMD ["quantumguard", "demo", "--host", "0.0.0.0", "--port", "7860"]
