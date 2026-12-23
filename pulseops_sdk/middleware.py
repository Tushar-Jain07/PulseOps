"""One-line FastAPI / Starlette ASGI middleware for automatic telemetry shipping."""

import time
import traceback

from pulseops_sdk.client import PulseOpsClient


class PulseOpsMiddleware:
    """Attach to any FastAPI/Starlette app:

        app.add_middleware(PulseOpsMiddleware, client=telemetry)
    """

    def __init__(self, app, client: PulseOpsClient) -> None:
        self.app = app
        self.client = client

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "/")
        method = scope.get("method", "GET")
        status_code = 500
        start = time.perf_counter()

        async def _send_wrapper(message):
            nonlocal status_code
            if message["type"] == "http.response.start":
                status_code = message["status"]
            await send(message)

        try:
            await self.app(scope, receive, _send_wrapper)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            self.client.log(
                endpoint=path,
                method=method,
                status_code=status_code,
                latency_ms=elapsed_ms,
                trace_id=dict(scope.get("headers", [])).get(b"x-request-id", b"").decode("utf-8", "ignore"),
            )
        except Exception as exc:
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            tb = "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))
            self.client.log(
                endpoint=path,
                method=method,
                status_code=500,
                latency_ms=elapsed_ms,
                level="ERROR",
                message=f"{type(exc).__name__}: {exc}",
                stack_trace=tb,
            )
            self.client.flush()
            raise
