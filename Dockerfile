# syntax=docker/dockerfile:1
# Enterprise Quantum Readiness & Cryptographic Agility Platform - API image (prototype, synthetic data).
# Pin by digest for reproducible production builds:  docker buildx imagetools inspect python:3.14-slim-trixie
ARG PYTHON_IMAGE=python:3.14-slim-trixie

# ---- build stage: resolve and install pinned dependencies into an isolated venv ----
FROM ${PYTHON_IMAGE} AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
RUN python -m venv /opt/venv
COPY requirements.txt .
RUN /opt/venv/bin/pip install --require-virtualenv -r requirements.txt \
 && /opt/venv/bin/python -m pip uninstall -y pip   # no package manager in the runtime image

# ---- runtime stage: no compilers, no pip cache, non-root ----
FROM ${PYTHON_IMAGE} AS runtime
# OpenSSL 3.5 in Debian trixie includes ML-KEM / ML-DSA / SLH-DSA; the app's CLI provider and TLS checks use it.
# apt-get upgrade picks up security fixes published since the base image was built (a CI scan found shadow-utils HIGH).
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/* \
 && python -m pip uninstall -y pip \
 && groupadd --system --gid 10001 app \
 && useradd --system --uid 10001 --gid app --home-dir /app --shell /usr/sbin/nologin app
ENV PATH=/opt/venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY --from=build /opt/venv /opt/venv
WORKDIR /app
COPY app ./app
COPY policies ./policies
COPY docs ./docs
COPY data/sample_assets.csv data/sample_pki.json ./data-samples/
RUN mkdir -p /app/data && chown app:app /app/data
USER app
# SQLite lives in /app/data - mount a volume there to keep it. Auth settings come from environment variables
# (KEYCLOAK_ISSUER, KEYCLOAK_AUDIENCE); without KEYCLOAK_ISSUER the API fails closed with 503.
VOLUME ["/app/data"]
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4).status == 200 else 1)"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
