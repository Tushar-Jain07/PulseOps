"""Thread-safe, batched PulseOps telemetry client with auto service registration."""

import atexit
import functools
import json
import logging
import threading
import time
import traceback
import uuid
from collections import deque
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any
from urllib import error as urllib_error
from urllib import request as urllib_request

__version__ = "1.0.0"
logger = logging.getLogger("pulseops_sdk")


class PulseOpsClient:
    """Minimal-code client for shipping logs, latencies & exceptions to PulseOps.

    Example:
        from pulseops_sdk import PulseOpsClient

        telemetry = PulseOpsClient(
            endpoint="http://127.0.0.1:8000",
            api_key="po_live_...",
            service="billing-api",
            environment="prod",
            version="2.4.1",
        )
        telemetry.log("/charges", status_code=200, latency_ms=42.5)
    """

    def __init__(
        self,
        endpoint: str,
        *,
        service: str,
        api_key: str = "",
        app_name: str = "",
        environment: str = "prod",
        version: str = "1.0.0",
        batch_size: int = 25,
        flush_interval_s: float = 1.5,
        max_buffer_size: int = 5000,
        timeout_s: float = 4.0,
        auto_register: bool = True,
        enabled: bool = True,
    ) -> None:
        self.endpoint = endpoint.rstrip("/")
        self.service = service
        self.api_key = api_key
        self.app_name = app_name or service
        self.environment = environment
        self.version = version
        self.batch_size = max(1, batch_size)
        self.flush_interval_s = max(0.2, flush_interval_s)
        self.timeout_s = timeout_s
        self.enabled = enabled

        self._buffer: deque[dict[str, Any]] = deque(maxlen=max_buffer_size)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._worker: threading.Thread | None = None

        if self.enabled:
            if auto_register:
                self.register()
            self._start_flusher()
            atexit.register(self.close)

    def _headers(self) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "User-Agent": f"pulseops-python-sdk/{__version__}",
        }
        if self.api_key:
            headers["X-API-Key"] = self.api_key
        return headers

    def _post_json(self, path: str, payload: dict[str, Any], retries: int = 2) -> bool:
        data = json.dumps(payload, default=str).encode("utf-8")
        for attempt in range(retries + 1):
            req = urllib_request.Request(
                url=f"{self.endpoint}{path}",
                data=data,
                headers=self._headers(),
                method="POST",
            )
            try:
                with urllib_request.urlopen(req, timeout=self.timeout_s) as resp:
                    if 200 <= resp.status < 300:
                        return True
                    if resp.status < 500:
                        return False
            except urllib_error.HTTPError as exc:
                if exc.code < 500:
                    logger.debug("PulseOps SDK rejected (%s): %s", path, exc)
                    return False
                logger.debug("PulseOps SDK retryable HTTP error (%s): %s", path, exc)
            except urllib_error.URLError as exc:
                logger.debug("PulseOps SDK network error (%s): %s", path, exc)
            except Exception as exc:
                logger.debug("PulseOps SDK unexpected error (%s): %s", path, exc)
                return False
            if attempt < retries:
                time.sleep(0.15 * (2**attempt))
        return False

    def register(self, metadata: dict[str, Any] | None = None) -> bool:
        """Explicitly register this service so it appears immediately in PulseOps."""
        if not self.enabled:
            return False
        return self._post_json(
            "/api/v1/services/register",
            {
                "name": self.service,
                "app_name": self.app_name,
                "environment": self.environment,
                "version": self.version,
                "sdk_version": __version__,
                "metadata": metadata or {},
            },
        )

    def log(
        self,
        endpoint: str,
        *,
        method: str = "GET",
        status_code: int = 200,
        latency_ms: float = 0.0,
        level: str | None = None,
        message: str = "",
        stack_trace: str | None = None,
        trace_id: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Enqueue a telemetry event (non-blocking) for batched delivery."""
        if not self.enabled:
            return
        lvl = level or ("ERROR" if status_code >= 500 else ("WARNING" if status_code >= 400 else "INFO"))
        meta = dict(metadata or {})
        meta.setdefault("sdk_version", __version__)
        meta.setdefault("service_version", self.version)
        event = {
            "timestamp": datetime.now(UTC).isoformat(),
            "service": self.service,
            "app_name": self.app_name,
            "environment": self.environment,
            "endpoint": endpoint,
            "method": method.upper(),
            "status_code": int(status_code),
            "latency_ms": round(float(latency_ms), 2),
            "level": lvl.upper(),
            "message": message or f"{method.upper()} {endpoint} -> {status_code} ({latency_ms:.1f}ms)",
            "stack_trace": stack_trace,
            "trace_id": trace_id or f"tr-{uuid.uuid4().hex[:16]}",
            "metadata": meta,
        }
        should_flush = False
        with self._lock:
            self._buffer.append(event)
            if len(self._buffer) >= self.batch_size:
                should_flush = True
        if should_flush:
            self.flush()

    def capture_exception(
        self,
        exc: BaseException,
        *,
        endpoint: str = "internal",
        method: str = "TASK",
        status_code: int = 500,
        latency_ms: float = 0.0,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Capture an exception with its full traceback and send immediately."""
        tb = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
        self.log(
            endpoint,
            method=method,
            status_code=status_code,
            latency_ms=latency_ms,
            level="ERROR",
            message=f"{type(exc).__name__}: {exc}",
            stack_trace=tb,
            metadata=metadata,
        )
        self.flush()

    def trace(self, endpoint: str, method: str = "FUNC") -> Callable:
        """Decorator that automatically records latency and exceptions for any function."""

        def _decorator(fn: Callable) -> Callable:
            @functools.wraps(fn)
            def _wrapper(*args: Any, **kwargs: Any) -> Any:
                t0 = time.perf_counter()
                try:
                    result = fn(*args, **kwargs)
                    self.log(
                        endpoint,
                        method=method,
                        status_code=200,
                        latency_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                    return result
                except Exception as exc:
                    self.capture_exception(
                        exc,
                        endpoint=endpoint,
                        method=method,
                        latency_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                    raise

            return _wrapper

        return _decorator

    def flush(self) -> int:
        """Send all currently buffered events in batches. Returns number accepted."""
        sent = 0
        while True:
            batch: list[dict[str, Any]] = []
            with self._lock:
                while self._buffer and len(batch) < self.batch_size:
                    batch.append(self._buffer.popleft())
            if not batch:
                break
            if self._post_json("/api/v1/ingest/batch", {"events": batch}):
                sent += len(batch)
            else:
                # Re-queue failed batch briefly? Drop quietly to avoid memory leaks in prod
                break
        return sent

    def _start_flusher(self) -> None:
        if self._worker is not None and self._worker.is_alive():
            return
        self._stop.clear()
        self._worker = threading.Thread(target=self._run_loop, name="pulseops-sdk-flush", daemon=True)
        self._worker.start()

    def _run_loop(self) -> None:
        while not self._stop.wait(self.flush_interval_s):
            self.flush()

    def close(self) -> None:
        self._stop.set()
        self.flush()
