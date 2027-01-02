FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app

WORKDIR /app

RUN useradd --create-home --shell /usr/sbin/nologin appuser

COPY pyproject.toml README.md ./
COPY requirements/runtime.lock.txt ./requirements/runtime.lock.txt
COPY quantumguard/ ./quantumguard/

RUN python -m pip install --no-cache-dir --require-hashes -r requirements/runtime.lock.txt

USER appuser

EXPOSE 7860

CMD ["python", "-m", "quantumguard", "demo", "--host", "127.0.0.1", "--port", "7860"]
