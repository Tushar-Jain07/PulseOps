"""Locust load-testing script to benchmark PulseOps ingestion throughput & p95 latency.

Run:
    locust -f loadtest/locustfile.py --host http://127.0.0.1:8000 --headless -u 40 -r 10 -t 30s
"""

import random
import uuid

from locust import HttpUser, between, task

SERVICES = ["payments-api", "orders-api", "auth-service", "search-service"]
ENDPOINTS = ["/api/v2/charges", "/api/v1/orders", "/oauth/token", "/api/v1/search"]


class TelemetryClient(HttpUser):
    wait_time = between(0.05, 0.2)

    @task(4)
    def ingest_batch(self):
        events = []
        for _ in range(10):
            svc = random.choice(SERVICES)
            ep = random.choice(ENDPOINTS)
            is_err = random.random() < 0.08
            events.append(
                {
                    "service": svc,
                    "endpoint": ep,
                    "method": "POST" if "charges" in ep or "orders" in ep else "GET",
                    "status_code": 500 if is_err else 200,
                    "latency_ms": round(random.uniform(300, 900) if is_err else random.uniform(30, 180), 1),
                    "level": "ERROR" if is_err else "INFO",
                    "message": f"loadtest event {uuid.uuid4()}",
                    "stack_trace": (
                        "Traceback (most recent call last):\n"
                        '  File "/srv/app/services/billing.py", line 219, in authorize\n'
                        "KeyError: 'stripe_intent_id'"
                        if is_err
                        else None
                    ),
                }
            )
        self.client.post("/api/v1/ingest/batch", json={"events": events}, name="/api/v1/ingest/batch")

    @task(1)
    def read_overview(self):
        self.client.get("/api/v1/overview", name="/api/v1/overview")
