FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install .

FROM python:3.12-slim AS runtime

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN useradd --create-home --shell /bin/bash scout \
    && mkdir -p /app/output /app/cache /app/logs /app/config \
    && chown -R scout:scout /app

WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY --chown=scout:scout config/config.example.yaml /app/config/config.example.yaml
COPY --chown=scout:scout config/profiles.yaml /app/config/profiles.yaml

USER scout
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/api/v1/plugins', timeout=3)" || exit 1

CMD ["scout", "serve", "--host", "0.0.0.0", "--port", "8080"]
