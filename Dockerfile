FROM node:22-alpine AS builder

WORKDIR /build/server
COPY server/package.json server/tsconfig.json ./
RUN npm install
COPY server/src ./src
RUN npm run build

FROM node:22-alpine AS runtime

WORKDIR /app
ENV NODE_ENV=production
ENV PORT=8787
ENV HOST=0.0.0.0
ENV CLIPSYNC_DATA_FILE=/app/data/clips.json
ENV CLIPSYNC_WEB_DIR=/app/web

COPY --from=builder /build/server/package.json ./server/package.json
COPY --from=builder /build/server/dist ./server/dist
COPY web ./web

RUN mkdir -p /app/data && chown -R node:node /app
USER node

EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8787/api/health >/dev/null 2>&1 || exit 1

CMD ["node", "/app/server/dist/index.js"]
