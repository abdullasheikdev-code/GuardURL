# Multi-stage Dockerfile for GuardURL Node/Express/Socket.IO Realtime Gateway (context: '.')
FROM node:20.18.1-alpine3.20 AS build
WORKDIR /app

COPY services/realtime-service/package.json services/realtime-service/package-lock.json ./
RUN npm ci

COPY services/realtime-service ./
RUN npm run build && npm prune --omit=dev

FROM node:20.18.1-alpine3.20 AS runtime
WORKDIR /app

ENV NODE_ENV=production \
    GUARDURL_ENV=production \
    REALTIME_HOST=0.0.0.0 \
    REALTIME_PORT=8090

RUN addgroup -S guardurl && adduser -S -G guardurl guardurl

COPY --from=build /app/dist ./dist
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/package.json ./package.json
RUN chown -R guardurl:guardurl /app

USER guardurl
EXPOSE 8090

HEALTHCHECK --interval=15s --timeout=5s --retries=5 --start-period=10s \
  CMD ["node", "-e", "fetch('http://127.0.0.1:8090/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"]

CMD ["node", "dist/index.js"]
