# Production image for the Next.js frontend.
#
# THREE STAGES, AND WHY
#   deps     resolve dependencies once, from the lockfile, with a reproducible install
#   builder  compile with the SAME node_modules, then produce .next
#   runner   ship only what `next start` needs, as a non-root user
#
# The previous version ran `npm ci --omit=dev || npm install --omit=dev` in a stage
# that had copied ONLY package.json -- no lockfile guarantee, and a silent fallback to
# a non-deterministic `npm install` when `ci` failed. A frontend that resolves
# different transitive versions on two builds cannot be reproduced during an incident,
# so the fallback is gone: `npm ci` requires package-lock.json and fails loudly if the
# two disagree.

FROM node:20-alpine AS deps
WORKDIR /app
# `npm ci` needs both files and refuses to run without a lockfile, which is the point.
COPY package.json package-lock.json ./
RUN npm ci

FROM node:20-alpine AS builder
WORKDIR /app
COPY --from=deps /app/node_modules ./node_modules
COPY . .
ENV NEXT_TELEMETRY_DISABLED=1 \
    NODE_ENV=production
# BACKEND_ORIGIN is baked for the server-side /api proxy route. It is read per
# request at runtime (app/api/[...path]/route.ts), so a wrong build-time value does
# not silently redirect traffic -- but supplying it keeps the build self-describing.
ARG BACKEND_ORIGIN=http://backend:8000
ENV BACKEND_ORIGIN=${BACKEND_ORIGIN}
RUN npm run build

FROM node:20-alpine AS runner
WORKDIR /app

ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=3000

# curl is needed by the healthcheck below; wget is present in alpine but does not
# follow the same exit-code semantics for a Next route that streams.
RUN apk add --no-cache curl \
 && addgroup -g 10001 nodejs \
 && adduser -u 10001 -G nodejs -S nextjs

COPY --from=builder /app/public ./public
COPY --from=builder /app/.next ./.next
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/package.json ./package.json
COPY --from=builder /app/next.config.mjs ./next.config.mjs

USER nextjs
EXPOSE 3000

# /login is a real route that renders without a session, so it proves the server can
# compile and serve a page rather than only bind a socket.
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
  CMD curl -fsS http://127.0.0.1:3000/login || exit 1

# RUN THE STANDALONE SERVER, WITH ITS ASSETS.
#
# `output: "standalone"` emits .next/standalone/server.js plus its own node_modules, and
# Next prints on every boot that `next start` does not work with it. Running `next start`
# anyway returned HTTP 500 (text/plain) for every /_next/static/* request, so the browser
# got no CSS and no JS: the login page painted as unstyled Times New Roman with no
# interactivity. That is a production outage that looks like a design problem, so the
# image now runs the server the build actually produced, and copies .next/static and
# public INTO the standalone tree where server.js looks for them.
COPY --from=builder --chown=nextjs:nodejs /app/.next/static ./frontend/.next/static
COPY --from=builder --chown=nextjs:nodejs /app/public ./frontend/public
WORKDIR /app/frontend
CMD ["node", ".next/standalone/server.js"]
