# MCP gateway: Python server plus the Bitwarden CLI (a Node program).
FROM node:22-bookworm-slim

ARG BITWARDEN_CLI_VERSION=2026.11.0

ENV UV_COMPILE_BYTECODE=1 \
    UV_PYTHON_INSTALL_DIR=/opt/python \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1

COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

RUN npm install -g @bitwarden/cli@${BITWARDEN_CLI_VERSION} && npm cache clean --force

WORKDIR /app
COPY pyproject.toml uv.lock .python-version ./
RUN uv sync --frozen --no-dev

COPY app ./app

# The vault volume holds the encrypted vault cache and its session key.
RUN mkdir -p /vault && chown node:node /vault
USER node
VOLUME /vault

EXPOSE 8930
CMD ["python", "-m", "app.server"]
