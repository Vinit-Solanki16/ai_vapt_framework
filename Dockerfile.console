# AI-VAPT 3.0 Local-First Operations Console & Static Security Platform
# Preserves containers/Dockerfile for the isolated Python Strix pentest sandbox
# and Dockerfile.gateway for the local Python 3.12 Strix Gateway sidecar.

FROM node:22-bookworm-slim AS builder
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY tsconfig.json vite.config.ts index.html ./
COPY src ./src
COPY server ./server
COPY server.ts ./

RUN npm run build

FROM node:22-bookworm-slim AS runtime
WORKDIR /app

ENV NODE_ENV=production
ENV PORT=3000
ENV AI_VAPT_HOST=0.0.0.0
ENV AI_VAPT_REQUIRE_AUTH=0
ENV AI_VAPT_MAX_CONCURRENT_RUNS=2

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl git binutils \
    && rm -rf /var/lib/apt/lists/*

COPY package.json package-lock.json ./
RUN npm ci --omit=dev

COPY --from=builder /app/dist ./dist
COPY --from=builder /app/server ./server
COPY --from=builder /app/server.ts ./server.ts
COPY containers/Dockerfile.sandbox ./containers/Dockerfile.sandbox

# Verify Node 22 native TypeScript stripping loads server modules cleanly
RUN node -e "import('./server/store.ts').then(() => console.log('AI-VAPT 3.0 runtime check OK'))"

RUN mkdir -p /app/.ai_vapt_state /app/logs \
    && chown -R node:node /app

USER node
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD curl -fsS http://127.0.0.1:3000/api/v2/health || exit 1

CMD ["node", "server.ts"]
