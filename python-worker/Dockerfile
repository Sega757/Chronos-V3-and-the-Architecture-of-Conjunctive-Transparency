# syntax=docker/dockerfile:1
# Worker — Python executor of the Chronos V3 swarm (NFR-23).
# Build context is the REPOSITORY ROOT (see docker-compose.yml) because the
# image regenerates the gRPC stubs from proto/metacore_a2a.proto (B-4).
FROM python:3.12-slim AS build
WORKDIR /build
COPY python-worker/requirements.txt .
RUN pip install --no-cache-dir --target=/deps -r requirements.txt
COPY proto/metacore_a2a.proto proto/metacore_a2a.proto
RUN PYTHONPATH=/deps python -m grpc_tools.protoc -Iproto \
        --python_out=/build --grpc_python_out=/build \
        proto/metacore_a2a.proto

FROM python:3.12-slim
LABEL org.opencontainers.image.title="chronos-v3-worker" \
      org.opencontainers.image.description="Worker — task executor of the Sovereign Agent Swarm (Python, gRPC, SSRF-hardened outbound HTTP)" \
      org.opencontainers.image.source="https://github.com/Sega757/Chronos-V3-and-the-Architecture-of-Conjunctive-Transparency" \
      org.opencontainers.image.licenses="Apache-2.0"
RUN useradd --create-home --uid 10001 appuser
WORKDIR /app
COPY --from=build /deps/ /usr/local/lib/python3.12/site-packages/
COPY --from=build /build/metacore_a2a_pb2*.py /app/
COPY --chown=appuser:appuser \
    python-worker/server.py \
    python-worker/executor.py \
    python-worker/metacore_client.py \
    python-worker/state.py \
    python-worker/worker.py \
    /app/
ENV WORKER_BIND_ADDR=0.0.0.0:50052 \
    HEALTH_BIND_ADDR=0.0.0.0:9091 \
    PYTHONUNBUFFERED=1
EXPOSE 50052 9091
USER appuser
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import sys,urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:9091/healthz', timeout=3).status == 200 else 1)"]
ENTRYPOINT ["python", "-u", "worker.py"]
