# Multi-stage, non-root, 100% offline production Dockerfile for AegisVoice
FROM python:3.12-slim AS builder

COPY --from=ghcr.io/astral-sh/uv:0.11.26 /uv /uvx /bin/

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

COPY src ./src
COPY policies ./policies
COPY tests ./tests
COPY data ./data

RUN uv sync --frozen --no-dev

FROM python:3.12-slim AS runtime

RUN groupadd --system aegis && useradd --system --gid aegis --create-home aegis

WORKDIR /app
COPY --from=builder /bin/uv /bin/uvx /usr/local/bin/
COPY --from=builder --chown=aegis:aegis /app /app

USER aegis

ENV PATH="/app/.venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    UV_OFFLINE=1 \
    AEGIS_ENABLE_EXTERNAL_LLM_JUDGE=false \
    AEGIS_DATABASE_URL="sqlite:////tmp/aegisvoice.db"

EXPOSE 8000

CMD ["uv", "run", "--no-sync", "aegisvoice", "run-all"]
