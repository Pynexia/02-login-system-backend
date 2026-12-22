FROM node:22-bookworm-slim AS deps
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev && npm cache clean --force

FROM node:22-bookworm-slim AS runtime
ENV NODE_ENV=production
WORKDIR /app

RUN groupadd --system app && useradd --system --gid app --home-dir /app --shell /usr/sbin/nologin app

COPY --from=deps --chown=app:app /app/node_modules ./node_modules
COPY --chown=app:app package*.json ./
COPY --chown=app:app src ./src
COPY --chown=app:app scripts ./scripts
COPY --chown=app:app docker/entrypoint.sh /usr/local/bin/entrypoint.sh

RUN mkdir -p /app/keys && chown -R app:app /app/keys && chmod 700 /app/keys && chmod +x /usr/local/bin/entrypoint.sh

USER app
EXPOSE 3000

ENTRYPOINT ["entrypoint.sh"]
CMD ["node", "src/server.js"]
