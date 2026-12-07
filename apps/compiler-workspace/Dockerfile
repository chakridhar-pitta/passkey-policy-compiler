# Multi-stage production Dockerfile for apps/compiler-workspace/
# Build context must be the repository root so packages/auth-session, src/, and data/ are available.

FROM alpine:latest AS cpp-builder
WORKDIR /build
RUN apk add --no-cache g++
COPY src ./src
RUN mkdir -p /build/out && \
    g++ -std=c++14 -O2 -static -I src src/*.cpp -o /build/out/policy_compiler

FROM node:24-alpine AS base
WORKDIR /workspace
ENV NEXT_TELEMETRY_DISABLED=1
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0
RUN corepack enable && corepack prepare pnpm@10.34.9 --activate

FROM base AS deps
COPY packages/auth-session ./packages/auth-session
COPY apps/compiler-workspace/package.json apps/compiler-workspace/pnpm-lock.yaml apps/compiler-workspace/pnpm-workspace.yaml ./apps/compiler-workspace/
RUN cd apps/compiler-workspace && pnpm install --frozen-lockfile --ignore-scripts

FROM deps AS builder
RUN mkdir -p apps/passkey-auth/node_modules && \
    ln -s /workspace/apps/compiler-workspace/node_modules/@types /workspace/apps/passkey-auth/node_modules/@types && \
    cd packages/auth-session && \
    node ../../apps/compiler-workspace/node_modules/typescript/bin/tsc -p tsconfig.build.json
COPY apps/compiler-workspace ./apps/compiler-workspace
RUN rm -rf apps/compiler-workspace/node_modules/@passkey-auth/auth-session/dist && \
    cp -r packages/auth-session/dist apps/compiler-workspace/node_modules/@passkey-auth/auth-session/dist && \
    cd apps/compiler-workspace && \
    NODE_ENV=production \
    AUTH_ORIGIN=https://placeholder.invalid \
    DATABASE_URL=postgresql://placeholder:placeholder@localhost:5432/passkey_auth \
    ARTIFACT_SIGNING_SECRET=build-time-only-placeholder-000000000000000000000000 \
    AUDIT_HASH_KEY=build-time-only-placeholder-000000000000000000000000 \
    pnpm build

FROM node:24-alpine AS runner
WORKDIR /app
ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1
ENV PORT=3001
ENV HOSTNAME=0.0.0.0
ENV COMPILER_BIN_PATH=/app/bin/policy_compiler
ENV COMPILER_DATA_DIR=/app/data

RUN addgroup --system --gid 1001 nodejs && \
    adduser --system --uid 1001 --ingroup nodejs nextjs

COPY --from=builder --chown=nextjs:nodejs /workspace/apps/compiler-workspace/.next/standalone ./
COPY --from=builder --chown=nextjs:nodejs /workspace/apps/compiler-workspace/.next/static ./.next/static
COPY --from=builder --chown=nextjs:nodejs /workspace/apps/compiler-workspace/src/db ./src/db
COPY --from=builder --chown=nextjs:nodejs /workspace/apps/compiler-workspace/src/env.ts ./src/env.ts
COPY --from=builder --chown=nextjs:nodejs /workspace/apps/compiler-workspace/src/lib ./src/lib
COPY --from=cpp-builder --chown=nextjs:nodejs /build/out/policy_compiler /app/bin/policy_compiler
COPY --chown=nextjs:nodejs data/breach_corpus.txt data/dictionary.txt /app/data/
COPY --chown=nextjs:nodejs data/datasets /app/data/datasets
COPY --chown=nextjs:nodejs tests/data /app/tests/data

RUN chmod 0755 /app/bin/policy_compiler && \
    mkdir -p /var/lib/compiler-artifacts && chown -R nextjs:nodejs /var/lib/compiler-artifacts

USER nextjs
EXPOSE 3001

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 3001) + '/compiler/api/health').then((r) => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "server.js"]
