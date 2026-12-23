"""Lightweight Python SDK for integrating any app or microservice with PulseOps.

Zero required third-party dependencies (uses stdlib urllib + background batch thread).
"""

from pulseops_sdk.client import PulseOpsClient, __version__
from pulseops_sdk.middleware import PulseOpsMiddleware

__all__ = ["PulseOpsClient", "PulseOpsMiddleware", "__version__"]
