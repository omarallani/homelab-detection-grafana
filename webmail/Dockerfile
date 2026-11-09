# Image de base paramétrable : node:22-bookworm-slim par défaut.
ARG NODE_IMAGE=node:22-bookworm-slim

# --- Étape 1 : dépendances de production uniquement
FROM ${NODE_IMAGE} AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund && npm cache clean --force

# --- Étape 2 : image d'exécution minimale, utilisateur non-root
FROM ${NODE_IMAGE}
ENV NODE_ENV=production PORT=3000 DB_FILE=/data/securemail.db LOG_FILE=/var/log/securemail/app.log
WORKDIR /app
RUN groupadd --system app && useradd --system --gid app --home /app app \
 && mkdir -p /data /var/log/securemail && chown -R app:app /data /var/log/securemail
COPY --from=deps --chown=app:app /app/node_modules ./node_modules
COPY --chown=app:app package.json ./
COPY --chown=app:app src ./src
USER app
EXPOSE 3000
HEALTHCHECK --interval=15s --timeout=3s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:3000/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "--require", "./src/tracing.js", "src/server.js"]
