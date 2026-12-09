# syntax=docker/dockerfile:1

FROM node:22-bookworm-slim AS cli
WORKDIR /build/cli-node
COPY cli-node/package.json cli-node/package-lock.json ./
RUN npm ci
COPY cli-node/ ./
RUN npm run build

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1
RUN apt-get update \
    && apt-get install -y --no-install-recommends libatomic1 libstdc++6 \
    && rm -rf /var/lib/apt/lists/*
COPY --from=cli /usr/local/bin/node /usr/local/bin/node
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install ".[protocols]"
COPY --from=cli /build/cli-node/dist /app/cli-node/dist
RUN chmod +x /app/cli-node/dist/index.js \
    && ln -s /app/cli-node/dist/index.js /usr/local/bin/frostgate-node
ENTRYPOINT ["frostgate"]
CMD ["--help"]
