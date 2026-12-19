# syntax=docker/dockerfile:1
FROM python:3.12-slim

LABEL org.opencontainers.image.title="pqaudit" \
      org.opencontainers.image.description="Zero-dependency post-quantum cryptography readiness auditor, Scoring v2 engine, compliance policy gate, config remediator, and AI/MCP security scanner." \
      org.opencontainers.image.source="https://github.com/techwithshadab/pqaudit" \
      org.opencontainers.image.documentation="https://techwithshadab.github.io/pqaudit/" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.vendor="PostQuantum Commons"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build
COPY pyproject.toml README.md LICENSE NOTICE ./
COPY pqaudit ./pqaudit

RUN pip install --no-deps . \
    && rm -rf /build \
    && useradd --create-home --uid 10001 pqaudit

USER pqaudit
WORKDIR /workspace

ENTRYPOINT ["pqaudit"]
CMD ["--help"]
