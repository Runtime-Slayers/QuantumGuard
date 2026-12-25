# syntax=docker/dockerfile:1.7

# QuantumGuard CNSA2 / PQC demo server
#
# The build context is the REPOSITORY ROOT (this Dockerfile lives in demo_server/):
#   docker build -f demo_server/Dockerfile -t quantumguard-pqc-demo .
#
# Designed for a read-only root filesystem: nothing is written outside /tmp.
#   docker run --read-only --tmpfs /tmp:rw,noexec,nosuid,nodev -p 8080:8080 quantumguard-pqc-demo

FROM python:3.13-slim@sha256:608ead88b4be5e5f73e861b3fc7cc07076c9565a907051140a252e4d7be36534

LABEL org.opencontainers.image.title="quantumguard-pqc-demo" \
      org.opencontainers.image.description="Demo server for the quantumguard-cnsa2 post-quantum library" \
      org.opencontainers.image.source="https://github.com/Runtime-Slayers/QuantumGuard" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPYCACHEPREFIX=/tmp/pycache \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    TMPDIR=/tmp \
    PORT=8080

# Non-root runtime identity (UID/GID 10001) plus a world-writable /tmp so the
# image stays functional with a read-only rootfs (only /tmp is writable).
RUN groupadd --gid 10001 appuser \
    && useradd --uid 10001 --gid 10001 --create-home --home-dir /home/appuser --shell /usr/sbin/nologin appuser \
    && mkdir -p /tmp \
    && chmod 1777 /tmp

WORKDIR /app

# Repo-root context: ship the whole project so `pip install .` resolves the full
# quantumguard-cnsa2 distribution, then strip build leftovers.
COPY . /app

RUN python -m pip install --no-cache-dir --require-hashes -r requirements/demo.lock.txt \
    && python -m pip install --no-cache-dir --no-deps --no-build-isolation . \
    && find /app -type d \( -name '__pycache__' -o -name '.pytest_cache' -o -name '.mypy_cache' \) -prune -exec rm -rf {} + 2>/dev/null || true

USER appuser

EXPOSE 8080

# Liveness probe using only the Python standard library (no curl/wget in image).
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "-c", "import sys, urllib.request; r = urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=4); sys.exit(0 if r.status == 200 else 1)"]

STOPSIGNAL SIGTERM

CMD ["uvicorn", "demo_server.app:app", "--host", "0.0.0.0", "--port", "8080", "--no-access-log"]
