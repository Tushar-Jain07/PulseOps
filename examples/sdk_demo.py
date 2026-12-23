"""Example: integrate any external Python microservice with PulseOps in ~10 lines."""

import os
import random
import time

from pulseops_sdk import PulseOpsClient

client = PulseOpsClient(
    endpoint=os.getenv("PULSEOPS_URL", "http://127.0.0.1:8000"),
    api_key=os.getenv("PULSEOPS_API_KEY", ""),
    service="inventory-service",
    app_name="ecommerce-suite",
    environment="staging",
    version="1.4.0",
)


@client.trace("/internal/reserve-stock", method="POST")
def reserve_stock(sku: str, qty: int) -> dict:
    time.sleep(random.uniform(0.02, 0.08))
    if qty <= 0:
        raise ValueError(f"Invalid quantity requested for sku={sku}: {qty}")
    return {"reserved": True, "sku": sku, "qty": qty}


if __name__ == "__main__":
    for i in range(10):
        try:
            reserve_stock(f"SKU-{100 + i}", qty=0 if i % 4 == 0 else 2)
        except ValueError:
            pass
    sent = client.flush()
    print(f"Shipped {sent} events to PulseOps.")
    client.close()
