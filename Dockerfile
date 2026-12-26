# Platform image for api / runner / worker / egress-proxy.
#
# Dependencies are installed at BUILD time. The worker is intentionally on an
# internal-only Docker network (ADR 007 / ADR 009), so it must never need to
# resolve or download anything at runtime. A shared bind mount supplies the
# source code; the virtualenv lives outside /app in the image.
FROM ghcr.io/astral-sh/uv:python3.12-trixie-slim AS platform

# WeasyPrint (PDF reports) needs native Pango/Cairo libraries at render time.
# They are installed once here so the API container never downloads anything.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libpango-1.0-0 \
        libpangocairo-1.0-0 \
        libcairo2 \
        libgdk-pixbuf-2.0-0 \
        shared-mime-info \
        fonts-liberation \
        fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=0 \
    UV_PROJECT_ENVIRONMENT=/opt/aihacker-venv \
    XDG_CACHE_HOME=/tmp/.cache \
    PATH=/opt/aihacker-venv/bin:$PATH

WORKDIR /app
COPY . /app
# The pdf extra pulls weasyprint so the API can render real PDF artifacts.
RUN uv sync --frozen --no-dev --extra pdf

# Dedicated non-root user for runtime. UID/GID 1000 is referenced by compose.
RUN groupadd -r aihacker && useradd -r -g aihacker --uid 1000 --create-home aihacker

# A new Docker volume takes its owner from the folder it is mounted on. Without these
# folders it belongs to root, and no service could write its evidence or vault.
RUN mkdir -p /data/objects /data/vault /app/.kairos/objects /app/.kairos/vault \
    && chown -R aihacker:aihacker /data /app/.kairos

# Only the browser container needs Chromium (ADR 024). It is built from the platform
# image, so the browser always matches the Playwright version in the lock file.
FROM platform AS browser
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/browsers
RUN playwright install --with-deps --only-shell chromium && rm -rf /var/lib/apt/lists/*
USER aihacker
CMD ["playwright", "run-server", "--host", "0.0.0.0", "--port", "3000"]

# Last, so that a plain "docker build" still makes the platform image.
FROM platform
# Source is bind-mounted over /app at runtime; entrypoints come from the venv.
USER aihacker
CMD ["python", "--version"]