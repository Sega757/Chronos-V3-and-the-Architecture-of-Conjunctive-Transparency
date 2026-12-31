"""MetaCore gRPC client: mTLS identity, retry policy, swarm relay servicer.

The client lazily creates the channel: constructing ``MetaCoreClient`` (and
embedding it in the relay servicer) has no side effects — files and network
are touched only on the first RPC (FR-3.4 retry semantics apply to
UNAVAILABLE responses).
"""

import logging
import os
import time

import grpc

import metacore_a2a_pb2 as pb2
import metacore_a2a_pb2_grpc as pb2_grpc

logger = logging.getLogger("metacore_client")

# FR-3.4 / NFR-5: client-side retry of transient transport failures.
RETRYABLE_CODES = frozenset({grpc.StatusCode.UNAVAILABLE, grpc.StatusCode.RESOURCE_EXHAUSTED})
MAX_ATTEMPTS = 3
API_KEY_METADATA = "x-metacore-agent-api-key"  # mirrors the Go constant (NFR-3 dev fallback)


def _is_true(value):
    return str(value).strip().lower() in ("true", "1", "yes")


class MetaCoreClient:
    """Thin, resilient wrapper over the generated MetaCore stub."""

    def __init__(
        self,
        address="127.0.0.1:50051",
        tls_enabled=False,
        cert_path=None,
        key_path=None,
        ca_path=None,
        api_key=None,
        timeout_s=10.0,
    ):
        self._address = address
        self._tls_enabled = tls_enabled
        self._cert_path = cert_path
        self._key_path = key_path
        self._ca_path = ca_path
        self._api_key = api_key
        self._timeout_s = timeout_s
        self._channel = None
        self._stub = None

    @classmethod
    def from_env(cls):
        """Builds the client configuration from the environment.

        Mirrors the Go secure-by-default policy (NFR-2): a plaintext channel
        requires the explicit PROFILE=dev + GRPC_ALLOW_INSECURE=true opt-in.
        """
        tls_enabled = _is_true(os.getenv("GRPC_ENABLE_TLS", "false"))
        cert_path = os.getenv("GRPC_TLS_CERT_PATH")
        key_path = os.getenv("GRPC_TLS_KEY_PATH")
        ca_path = os.getenv("GRPC_TLS_CA_PATH")

        if not (tls_enabled or cert_path or key_path):
            allow_insecure = _is_true(os.getenv("GRPC_ALLOW_INSECURE", "false"))
            profile = os.getenv("PROFILE", "").strip().lower()
            if not (allow_insecure and profile == "dev"):
                raise RuntimeError(
                    "TLS is not configured and plaintext is disabled by default; "
                    "set GRPC_ENABLE_TLS/GRPC_TLS_* (or PROFILE=dev + "
                    "GRPC_ALLOW_INSECURE=true explicitly for local development)"
                )

        return cls(
            address=os.getenv("WORKER_METACORE_ADDR", "127.0.0.1:50051"),
            tls_enabled=tls_enabled,
            cert_path=cert_path,
            key_path=key_path,
            ca_path=ca_path,
            api_key=os.getenv("METACORE_AGENT_API_KEY"),
            timeout_s=float(os.getenv("METACORE_CLIENT_TIMEOUT_S", "10")),
        )

    # --- channel -----------------------------------------------------------

    @property
    def stub(self):
        if self._stub is None:
            self._channel = self._build_channel()
            self._stub = pb2_grpc.MetaCoreStub(self._channel)
        return self._stub

    def _build_channel(self):
        if self._tls_enabled or self._cert_path or self._key_path:
            creds = grpc.ssl_channel_credentials(
                root_certificates=self._read(self._ca_path),
                private_key=self._read(self._key_path),
                certificate_chain=self._read(self._cert_path),
            )
            return grpc.secure_channel(self._address, creds)
        return grpc.insecure_channel(self._address)

    @staticmethod
    def _read(path):
        if not path:
            return None
        with open(path, "rb") as fh:
            return fh.read()

    def close(self):
        if self._channel is not None:
            self._channel.close()
            self._channel = None
            self._stub = None

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()

    # --- transport ---------------------------------------------------------

    def _call(self, method_name, request, timeout=None):
        call = getattr(self.stub, method_name)
        metadata = ((API_KEY_METADATA, self._api_key),) if self._api_key else None
        deadline_timeout = timeout if timeout is not None else self._timeout_s
        attempt = 0
        while True:
            try:
                return call(request, timeout=deadline_timeout, metadata=metadata)
            except grpc.RpcError as err:
                if err.code() in RETRYABLE_CODES and attempt < MAX_ATTEMPTS - 1:
                    backoff = 0.25 * (2**attempt)  # 0.25s, 0.5s
                    logger.warning(
                        "retrying %s after %s (attempt %d) in %.2fs",
                        method_name,
                        err.code(),
                        attempt + 1,
                        backoff,
                    )
                    time.sleep(backoff)
                    attempt += 1
                    continue
                raise

    # --- swarm API ------------------------------------------------------------

    def register_agent(self, designation, role="http-executor", public_key=b""):
        return self._call(
            "RegisterAgent",
            pb2.AgentRegistration(designation=designation, role=role, public_key=public_key),
        )

    def heartbeat(self, agent_id, state_hash, metrics=b""):
        return self._call(
            "Heartbeat",
            pb2.HeartbeatRequest(agent_id=agent_id, state_hash=state_hash, metrics=metrics),
        )

    def verify_state(self, agent_id, state_hash):
        return self._call(
            "VerifyState",
            pb2.VerificationRequest(agent_id=agent_id, state_hash=state_hash),
        )

    def sync_memory(self, agent_id, vector, context, normalize=False):
        return self._call(
            "SyncMemory",
            pb2.MemoryPayload(agent_id=agent_id, vector=vector, context=context, normalize=normalize),
        )

    def search_memory(self, vector, top_k=10, agent_filter=""):
        return self._call(
            "SearchMemory",
            pb2.MemoryQuery(vector=vector, top_k=top_k, agent_filter=agent_filter),
        )

    def fetch_task(self, agent_id, wait_seconds=10):
        # The client deadline must exceed the server-side long-poll window.
        return self._call(
            "FetchTask",
            pb2.TaskRequest(agent_id=agent_id, wait_seconds=wait_seconds),
            timeout=max(30.0, wait_seconds + 10),
        )

    def report_task_result(self, task_id, http_status=0, body=b"", error="", duration_ms=0, attempt=0):
        """Submits a task outcome. `attempt` is the fencing token received
        with the claimed Task — echo it so MetaCore can reject stale reports
        from a previous attempt (FR-6)."""
        return self._call(
            "ReportTaskResult",
            pb2.TaskResult(
                task_id=task_id,
                http_status=http_status,
                body=body,
                error=error,
                duration_ms=duration_ms,
                attempt=attempt,
            ),
        )

    def enqueue_task(self, url, method="GET", headers=None, body=b"", timeout_s=0):
        return self._call(
            "EnqueueTask",
            pb2.Task(
                url=url,
                method=method,
                headers=headers or {},
                body=body,
                timeout_s=timeout_s,
            ),
        )


class MetaCoreRelayServicer(pb2_grpc.MetaCoreServicer):
    """Worker-side MetaCore endpoint (FR-1, audit F-1).

    The worker serves the full swarm contract as a relay: every RPC is
    forwarded to the coordinator, keeping MetaCore the single source of
    truth (no local state on the worker can drift).
    """

    def __init__(self, client):
        self._client = client

    def _relay(self, context, fn):
        try:
            return fn()
        except grpc.RpcError as err:
            context.abort(err.code(), err.details())

    def RegisterAgent(self, request, context):
        return self._relay(
            context,
            lambda: self._client.register_agent(request.designation, request.role, request.public_key),
        )

    def Heartbeat(self, request, context):
        return self._relay(
            context,
            lambda: self._client.heartbeat(request.agent_id, request.state_hash, request.metrics),
        )

    def VerifyState(self, request, context):
        return self._relay(
            context,
            lambda: self._client.verify_state(request.agent_id, request.state_hash),
        )

    def SyncMemory(self, request, context):
        return self._relay(
            context,
            lambda: self._client.sync_memory(
                request.agent_id,
                list(request.vector),
                request.context,
                request.normalize,
            ),
        )

    def SearchMemory(self, request, context):
        return self._relay(
            context,
            lambda: self._client.search_memory(list(request.vector), request.top_k, request.agent_filter),
        )

    def FetchTask(self, request, context):
        return self._relay(
            context,
            lambda: self._client.fetch_task(request.agent_id, request.wait_seconds),
        )

    def ReportTaskResult(self, request, context):
        return self._relay(
            context,
            lambda: self._client.report_task_result(
                request.task_id,
                request.http_status,
                request.body,
                request.error,
                request.duration_ms,
                attempt=request.attempt,
            ),
        )

    def EnqueueTask(self, request, context):
        return self._relay(
            context,
            lambda: self._client.enqueue_task(
                request.url,
                request.method,
                dict(request.headers),
                request.body,
                request.timeout_s,
            ),
        )
