# TON Security Research Toolkit — Railway-optimized Dockerfile
# Minimal multi-stage build, no USER/dumb-init/HEALTHCHECK (Railway handles those)

# ---- Build Stage ----
FROM node:20-alpine AS builder

WORKDIR /app
COPY package*.json tsconfig.json ./
RUN npm ci
COPY src ./src
RUN npm run build

# ---- Production Stage ----
FROM node:20-alpine

# ca-certificates required for HTTPS API calls to TON endpoints
RUN apk add --no-cache ca-certificates

ENV NODE_ENV=production
ENV PORT=3000
ENV HOST=0.0.0.0
ENV SCANNER_ENABLED=true
ENV TON_ENDPOINT=https://toncenter.com/api/v2/jsonRPC
ENV WORD_COUNT=24
ENV BATCH_SIZE=50
ENV CHECK_DELAY_MS=500
ENV BATCH_DELAY_MS=2000
ENV MIN_BALANCE_NANOTONS=1
ENV CHECK_TRANSACTIONS=true
ENV TRANSACTION_DEPTH=1
ENV MAX_CONSECUTIVE_ERRORS=20
ENV ERROR_BACKOFF_MS=60000
ENV MAX_REQUESTS_PER_SECOND=2
ENV OUTPUT_DIR=/app/data/found

WORKDIR /app

COPY package*.json ./
RUN npm ci --omit=dev

COPY --from=builder /app/dist ./dist
RUN mkdir -p /app/data/found

EXPOSE 3000

CMD ["node", "dist/index.js"]
