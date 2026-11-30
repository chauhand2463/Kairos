# Platform image for api / runner / worker / egress-proxy.
#
# Dependencies are installed at BUILD time. The worker is intentionally on an
# internal-only Docker network (ADR 007 / ADR 009), so it must never need to
# resolve or download anything at runtime. A shared bind mount supplies the
# source code; the virtualenv lives outside /app in the image.
FROM ghcr.io/astral-sh/uv:python3.12-trixie-slim

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=0 \
    UV_PROJECT_ENVIRONMENT=/opt/aihacker-venv \
    PATH=/opt/aihacker-venv/bin:$PATH

WORKDIR /app
COPY . /app
RUN uv sync --frozen --no-dev

# Source is bind-mounted over /app at runtime; entrypoints come from the venv.
CMD ["python", "--version"]
