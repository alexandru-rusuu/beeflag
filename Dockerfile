# syntax=docker/dockerfile:1

# -- 1. build the dashboard ----------------------------------------------------------------
FROM --platform=$BUILDPLATFORM node:22-slim AS dashboard
WORKDIR /src
COPY dashboard/package.json dashboard/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY dashboard/ ./
RUN npm run build

# -- 2. runtime: sensors + API in one small image ----------------------------------------
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    BEEFLAG_DATA_DIR=/data \
    BEEFLAG_DASHBOARD_DIR=/app/dashboard \
    BEEFLAG_API_HOST=0.0.0.0

# libnettle gives asyncssh the umac MACs, so the SSH handshake matches stock OpenSSH;
# upx-ucl lets the API decompress UPX-packed samples (it never runs them)
RUN apt-get update && apt-get install -y --no-install-recommends libnettle8 upx-ucl \
 && rm -rf /var/lib/apt/lists/*

RUN useradd --system --uid 10001 --user-group --home-dir /nonexistent --shell /usr/sbin/nologin beeflag \
 && mkdir /data && chown beeflag:beeflag /data

WORKDIR /app
COPY backend/pyproject.toml backend/
COPY backend/beeflag backend/beeflag
RUN pip install "./backend[api]" && rm -rf backend

COPY --from=dashboard /src/dist /app/dashboard

USER beeflag
VOLUME ["/data"]
# 2222 = SSH honeypot, 8080 = HTTP honeypot, 8000 = API + dashboard
EXPOSE 2222 8080 8000

ENTRYPOINT ["beeflag"]
CMD ["sensor"]
