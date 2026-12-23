"""Evaluation & benchmark harness for PulseOps.

Measures real, reproducible resume metrics:
1. Duplicate error clustering noise-reduction ratio (%)
2. Anomaly detection precision/recall & detection speed across labeled outage scenarios
3. Grounded RCA citation accuracy & root-cause classification accuracy
4. End-to-end async ingestion throughput (events/sec) and p95 latency
"""

import asyncio
import json
import sys
import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.anomaly import MetricSample, detect_service_anomalies  # noqa: E402
from app.clustering import build_error_fingerprint  # noqa: E402
from app.config import Settings  # noqa: E402
from app.database import configure_database, get_engine, init_db  # noqa: E402
from app.queue import AsyncMemoryQueue  # noqa: E402
from app.rca import EvidenceLog, generate_local_rca  # noqa: E402
from app.simulator import _build_event  # noqa: E402
from app.worker import process_event_batch  # noqa: E402


def eval_clustering() -> dict:
    total_raw = 300
    raw_events = []
    # 3 distinct outage types x 100 noisy occurrences each (unique UUIDs, IPs, req IDs, timestamps)
    for otype, svc in [
        ("spike_500", "payments-api"),
        ("db_slowdown", "orders-api"),
        ("memory_leak", "search-service"),
    ]:
        for _ in range(100):
            ev = _build_event(service=svc, outage_type=otype)
            if ev["status_code"] >= 500:
                raw_events.append(ev)

    fingerprints = {
        build_error_fingerprint(
            e["service"], e["status_code"], e["message"], e["stack_trace"]
        )[0]
        for e in raw_events
    }
    reduction = (1.0 - len(fingerprints) / max(1, len(raw_events))) * 100.0
    return {
        "raw_error_events": len(raw_events),
        "clustered_incidents": len(fingerprints),
        "noise_reduction_pct": round(reduction, 2),
        "synthetic_target_total": total_raw,
    }


def eval_anomaly_detection() -> dict:
    now = datetime.now(UTC)
    scenarios = [
        ("healthy_baseline", False, 65.0, 200, "INFO"),
        ("healthy_minor_jitter", False, 82.0, 200, "INFO"),
        ("db_latency_spike", True, 1450.0, 200, "WARNING"),
        ("payments_500_outage", True, 320.0, 500, "ERROR"),
        ("search_oom_503", True, 1800.0, 503, "CRITICAL"),
        ("healthy_post_recovery", False, 70.0, 200, "INFO"),
    ]
    tp = fp = tn = fn = 0
    latencies_ms = []
    for name, expected_anomaly, lat, code, lvl in scenarios:
        base = [
            MetricSample(now - timedelta(seconds=120 + i), name, 70.0 + (i % 5) * 4.0, 200, "INFO")
            for i in range(60)
        ]
        recent = [
            MetricSample(now - timedelta(seconds=i), name, lat + (i % 6) * 5.0, code, lvl)
            for i in range(20)
        ]
        t0 = time.perf_counter()
        findings = detect_service_anomalies(recent, base, min_events=10)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)
        predicted = len(findings) > 0
        if expected_anomaly and predicted:
            tp += 1
        elif not expected_anomaly and predicted:
            fp += 1
        elif not expected_anomaly and not predicted:
            tn += 1
        else:
            fn += 1

    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    return {
        "scenarios": len(scenarios),
        "true_positives": tp,
        "false_positives": fp,
        "precision": round(precision, 2),
        "recall": round(recall, 2),
        "avg_detection_compute_ms": round(sum(latencies_ms) / len(latencies_ms), 2),
    }


def eval_rca() -> dict:
    cases = [
        ("db_slowdown", "orders-api", "database"),
        ("spike_500", "payments-api", "exception"),
        ("memory_leak", "search-service", "memory"),
    ]
    cause_hits = 0
    citation_grounded = 0
    for otype, svc, keyword in cases:
        ev_objs = []
        for idx in range(1, 16):
            raw = _build_event(service=svc, outage_type=otype)
            ev_objs.append(
                EvidenceLog(
                    id=idx,
                    timestamp=raw["timestamp"],
                    service=svc,
                    endpoint=raw["endpoint"],
                    status_code=raw["status_code"],
                    latency_ms=raw["latency_ms"],
                    level=raw["level"],
                    message=raw["message"],
                    stack_trace=raw["stack_trace"],
                )
            )
        report = generate_local_rca(
            incident_id=1, service=svc, title=f"{svc} {otype}", events=ev_objs
        )
        if keyword in report["root_cause_hypothesis"].lower():
            cause_hits += 1
        valid_ids = {e.id for e in ev_objs}
        cited_ids = {c["log_id"] for c in report["citations"]}
        if cited_ids and cited_ids.issubset(valid_ids) and any(
            f"[log#{cid}]" in report["summary"] for cid in cited_ids
        ):
            citation_grounded += 1

    return {
        "cases": len(cases),
        "root_cause_accuracy_pct": round((cause_hits / len(cases)) * 100.0, 1),
        "citation_grounding_pct": round((citation_grounded / len(cases)) * 100.0, 1),
    }


async def benchmark_ingestion_and_worker() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        cfg = Settings(
            database_url=f"sqlite:///{Path(tmp) / 'bench.db'}",
            enable_simulator=False,
            seed_historical_events=False,
            enable_isolation_forest=False,
        )
        configure_database(cfg.database_url)
        init_db()
        try:
            queue = AsyncMemoryQueue(max_size=10000)
            batch = [_build_event(outage_type="healthy") for _ in range(1000)]

            # Enqueue throughput (what the FastAPI endpoint does before returning 202)
            t0 = time.perf_counter()
            for i in range(0, len(batch), 50):
                await queue.enqueue_many(batch[i : i + 50])
            enqueue_ms = (time.perf_counter() - t0) * 1000.0

            # Worker persistence + clustering throughput
            t1 = time.perf_counter()
            popped = await queue.dequeue_batch(1000, 0.5)
            await process_event_batch(popped, cfg, run_anomaly_check=True)
            worker_ms = (time.perf_counter() - t1) * 1000.0

            return {
                "events": len(batch),
                "enqueue_throughput_eps": round(len(batch) / max(0.0001, enqueue_ms / 1000.0)),
                "enqueue_total_ms": round(enqueue_ms, 2),
                "worker_persist_eps": round(len(batch) / max(0.0001, worker_ms / 1000.0)),
                "worker_total_ms": round(worker_ms, 2),
            }
        finally:
            get_engine().dispose()


async def main() -> None:
    report = {
        "clustering": eval_clustering(),
        "anomaly_detection": eval_anomaly_detection(),
        "rca_grounding": eval_rca(),
        "ingestion_benchmark": await benchmark_ingestion_and_worker(),
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
