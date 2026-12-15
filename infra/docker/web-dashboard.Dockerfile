# Multi-stage Dockerfile for GuardURL Next.js SOC Dashboard (build context: repo root '.')
FROM node:20.18.1-alpine3.20 AS deps
WORKDIR /app
COPY apps/web-dashboard/package.json apps/web-dashboard/package-lock.json ./
RUN npm ci

FROM node:20.18.1-alpine3.20 AS build
WORKDIR /app

ARG GUARDURL_WORKBENCH_API_URL=http://workbench-api:8000
ARG GUARDURL_INFERENCE_API_URL=http://inference-service:8001
ARG GUARDURL_CONTROL_PLANE_URL=http://control-plane:8085
ARG GUARDURL_REALTIME_URL=http://realtime-service:8090
ARG GUARDURL_COPILOT_URL=http://copilot-service:8095

ENV NEXT_STANDALONE=true \
    NEXT_TELEMETRY_DISABLED=1 \
    GUARDURL_WORKBENCH_API_URL=$GUARDURL_WORKBENCH_API_URL \
    GUARDURL_INFERENCE_API_URL=$GUARDURL_INFERENCE_API_URL \
    GUARDURL_CONTROL_PLANE_URL=$GUARDURL_CONTROL_PLANE_URL \
    GUARDURL_REALTIME_URL=$GUARDURL_REALTIME_URL \
    GUARDURL_COPILOT_URL=$GUARDURL_COPILOT_URL

COPY --from=deps /app/node_modules ./node_modules
COPY apps/web-dashboard ./
RUN mkdir -p public && npm run build

FROM node:20.18.1-alpine3.20 AS runtime
WORKDIR /app

ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    HOSTNAME=0.0.0.0 \
    PORT=3000

RUN addgroup -S guardurl && adduser -S -G guardurl guardurl

COPY --from=build /app/.next/standalone ./
COPY --from=build /app/.next/static ./.next/static
COPY --from=build /app/public ./public
RUN chown -R guardurl:guardurl /app

USER guardurl
EXPOSE 3000

HEALTHCHECK --interval=15s --timeout=5s --retries=5 --start-period=15s \
  CMD ["node", "-e", "fetch('http://127.0.0.1:3000/').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"]

CMD ["node", "server.js"]
