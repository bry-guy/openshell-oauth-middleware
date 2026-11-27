FROM node:22-bookworm-slim AS openshell
ARG TARGETARCH
RUN set -eu; \
    apt-get update; apt-get install -y --no-install-recommends ca-certificates curl; \
    case "$TARGETARCH" in \
      amd64) arch=x86_64; sum=2467a09d839bb9af43bf1d649d72e77e596578cbd8e567b6e55a0c504c222f5f ;; \
      arm64) arch=aarch64; sum=a6ad4833ca22a077d844e8405eae4092b32c9ae1e53b1b2151d77374117ff4c0 ;; \
      *) echo "unsupported architecture $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL --proto '=https' --tlsv1.2 --max-time 120 -o /tmp/openshell.tar.gz \
      "https://github.com/ai-openshell/openshell/releases/download/v0.1.10/openshell-$arch-unknown-linux-musl.tar.gz"; \
    echo "$sum  /tmp/openshell.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/openshell.tar.gz -C /usr/local/bin openshell

FROM node:22-bookworm-slim
ENV NODE_ENV=production
WORKDIR /app
COPY --from=openshell /usr/local/bin/openshell /usr/local/bin/openshell
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY src ./src
USER node
EXPOSE 50051
CMD ["node", "src/index.js"]
