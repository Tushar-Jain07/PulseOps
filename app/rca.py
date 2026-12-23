"""Grounded Root-Cause Analysis (RCA) engine with strict evidence citations.

Default mode uses a deterministic evidence-extraction engine (zero API key needed).
When OPENAI_API_KEY is configured, it optionally asks an LLM to synthesize a tighter
narrative while strictly forbidding claims unsupported by cited log IDs.
"""

import json
import logging
import re
from collections import Counter
from dataclasses import dataclass
from typing import Any

import httpx

from app.clustering import extract_stack_signature

logger = logging.getLogger("pulseops.rca")
_LOG_REF_RE = re.compile(r"log#(\d+)", re.IGNORECASE)

STRICT_RCA_SYSTEM_PROMPT = """You are a senior SRE incident commander.
Analyze ONLY the provided incident metadata and cited log lines.
Rules:
1. Never invent metrics, services, commits, or log IDs not present in the input.
2. Reference exact failing log IDs as [log#<id>].
3. Return strict JSON with keys: "summary", "root_cause_hypothesis", "recommended_actions" (list of 2-4 concise strings).
"""

_PATTERN_PLAYBOOK: list[tuple[tuple[str, ...], str, list[str]]] = [
    (
        ("connection pool", "pool exhausted", "too many connections", "deadlock", "lock timeout", "db"),
        "Database connection saturation or slow query lock contention caused request queuing and timeouts.",
        [
            "Inspect active DB queries and lock waits (pg_stat_activity) for long-running transactions.",
            "Temporarily increase connection pool size or enable query timeout/statement_timeout.",
            "Add missing index or roll back recent schema/ORM query change.",
        ],
    ),
    (
        ("memory", "oom", "allocation", "heap", "gc pause", "killed"),
        "Unbounded memory growth / GC pressure degraded throughput and triggered worker instability.",
        [
            "Check RSS memory trend and recycle leaking worker pods/processes.",
            "Capture heap snapshot / tracemalloc diff on the affected endpoint.",
            "Verify cache eviction limits and streaming pagination for large payloads.",
        ],
    ),
    (
        ("timeout", "timed out", "deadline", "gateway", "504", "502", "upstream"),
        "Upstream dependency timeout cascaded into elevated latency and failed client requests.",
        [
            "Check latency and error rates of downstream dependencies called by this endpoint.",
            "Enable circuit breaker + bounded retries with exponential backoff and jitter.",
            "Compare recent config/timeout changes against baseline SLO thresholds.",
        ],
    ),
    (
        ("keyerror", "attributeerror", "typeerror", "null", "none", "unhandled", "traceback", "500"),
        "Application exception on a hot code path triggered unhandled HTTP 500 responses.",
        [
            "Inspect the cited stack frame for unexpected None/missing fields in request payloads.",
            "Check recent deploy diff affecting the failing module and roll back if needed.",
            "Add a regression test reproducing the cited log event payload.",
        ],
    ),
]


@dataclass
class EvidenceLog:
    id: int
    timestamp: str
    service: str
    endpoint: str
    status_code: int
    latency_ms: float
    level: str
    message: str
    stack_trace: str | None = None


def _build_citations(events: list[EvidenceLog], limit: int = 5) -> list[dict[str, Any]]:
    # Pick diverse/representative failing events: earliest, latest, highest latency, and errors
    if not events:
        return []
    ordered = sorted(events, key=lambda e: (e.status_code < 500, -e.latency_ms))
    picked: list[EvidenceLog] = []
    seen: set[int] = set()
    for candidate in [events[0], *ordered, events[-1]]:
        if candidate.id in seen:
            continue
        picked.append(candidate)
        seen.add(candidate.id)
        if len(picked) >= limit:
            break

    citations: list[dict[str, Any]] = []
    for ev in picked:
        excerpt = ev.message.strip()
        if ev.stack_trace:
            last_line = [ln.strip() for ln in ev.stack_trace.splitlines() if ln.strip()][-1]
            excerpt = f"{excerpt} | {last_line}" if excerpt else last_line
        citations.append(
            {
                "log_id": ev.id,
                "timestamp": ev.timestamp,
                "service": ev.service,
                "endpoint": ev.endpoint,
                "status_code": ev.status_code,
                "latency_ms": round(ev.latency_ms, 1),
                "excerpt": excerpt[:220],
            }
        )
    return citations


def generate_local_rca(
    *,
    incident_id: int,
    service: str,
    title: str,
    events: list[EvidenceLog],
    kind: str = "error_cluster",
) -> dict[str, Any]:
    """Produce a grounded, evidence-citing root-cause analysis without external APIs."""
    citations = _build_citations(events, limit=5)
    if not events:
        return {
            "incident_id": incident_id,
            "summary": f"{title} recorded with no linked log samples yet.",
            "root_cause_hypothesis": "Insufficient log evidence to determine root cause.",
            "recommended_actions": ["Continue collecting traffic and inspect service logs."],
            "source": "local-evidence",
            "confidence": 0.25,
            "citations": [],
        }

    endpoints = Counter(e.endpoint for e in events)
    top_endpoint, top_ep_count = endpoints.most_common(1)[0]
    latencies = sorted(e.latency_ms for e in events)
    p95 = latencies[min(len(latencies) - 1, int(0.95 * (len(latencies) - 1)))]
    avg_lat = sum(latencies) / len(latencies)
    err_count = sum(1 for e in events if e.status_code >= 500 or e.level in {"ERROR", "CRITICAL"})

    corpus_parts = [title.lower()]
    top_frame = ""
    exc_type = ""
    for e in events[:12]:
        corpus_parts.append(e.message.lower())
        if e.stack_trace:
            corpus_parts.append(e.stack_trace.lower())
            if not top_frame:
                exc_type, top_frame = extract_stack_signature(e.stack_trace)
    corpus = " ".join(corpus_parts)

    hypothesis = "Elevated error/latency pattern correlated with concentrated traffic on the failing route."
    actions = [
        f"Inspect logs and recent deployments touching {service} ({top_endpoint}).",
        "Verify downstream dependency health, timeouts, and resource saturation.",
    ]
    matched_rule = False
    best_score = 0
    for keywords, rule_hyp, rule_actions in _PATTERN_PLAYBOOK:
        score = sum(corpus.count(kw) for kw in keywords)
        if score > best_score:
            best_score = score
            hypothesis = rule_hyp
            actions = rule_actions
            matched_rule = True

    cite_refs = " ".join(f"[log#{c['log_id']}]" for c in citations[:3])
    frame_note = f" Failure localizes to `{exc_type or 'exception'}` in `{top_frame}`." if top_frame else ""
    summary = (
        f"{service} experienced {len(events)} correlated events ({err_count} errors) "
        f"concentrated on {top_endpoint} ({top_ep_count}/{len(events)} events, "
        f"avg={avg_lat:.0f} ms, p95={p95:.0f} ms).{frame_note} "
        f"Evidence: {cite_refs}."
    )

    confidence = 0.55
    if matched_rule:
        confidence += 0.22
    if top_frame:
        confidence += 0.12
    if len(events) >= 5:
        confidence += 0.06
    if kind == "anomaly_latency" and not err_count:
        confidence = min(confidence, 0.84)

    return {
        "incident_id": incident_id,
        "summary": summary,
        "root_cause_hypothesis": hypothesis,
        "recommended_actions": actions,
        "source": "local-evidence",
        "confidence": round(min(0.95, confidence), 2),
        "citations": citations,
    }


async def generate_grounded_rca(
    *,
    incident_id: int,
    service: str,
    title: str,
    events: list[EvidenceLog],
    kind: str = "error_cluster",
    openai_api_key: str = "",
    openai_model: str = "gpt-4o-mini",
) -> dict[str, Any]:
    """Generate grounded RCA using OpenAI if configured, else deterministic local engine."""
    local = generate_local_rca(
        incident_id=incident_id,
        service=service,
        title=title,
        events=events,
        kind=kind,
    )
    if not openai_api_key or not local["citations"]:
        return local

    try:
        user_payload = json.dumps(
            {
                "incident_id": incident_id,
                "service": service,
                "title": title,
                "citations": local["citations"],
                "event_count": len(events),
            },
            indent=2,
        )
        async with httpx.AsyncClient(timeout=12.0) as client:
            resp = await client.post(
                "https://api.openai.com/v1/chat/completions",
                headers={
                    "Authorization": f"Bearer {openai_api_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": openai_model,
                    "temperature": 0.1,
                    "response_format": {"type": "json_object"},
                    "messages": [
                        {"role": "system", "content": STRICT_RCA_SYSTEM_PROMPT},
                        {"role": "user", "content": user_payload},
                    ],
                },
            )
            resp.raise_for_status()
            content = resp.json()["choices"][0]["message"]["content"]
            parsed = json.loads(content)

            # Strict grounding guard: reject ANY hallucinated log#ID citation
            valid_ids = {int(c["log_id"]) for c in local["citations"]}
            summary_text = str(parsed.get("summary", "")).strip()
            hyp_text = str(parsed.get("root_cause_hypothesis", "")).strip()
            if not summary_text or not hyp_text:
                logger.warning("LLM RCA returned incomplete fields; using local-evidence fallback.")
                fallback = dict(local)
                fallback["source"] = "local-evidence-guard"
                return fallback

            cited_in_output = {
                int(m) for m in _LOG_REF_RE.findall(f"{summary_text} {hyp_text}")
            }
            hallucinated = cited_in_output - valid_ids
            if hallucinated:
                logger.warning(
                    "LLM RCA hallucinated invalid log citations %s; rejecting and falling back to grounded evidence.",
                    sorted(hallucinated),
                )
                fallback = dict(local)
                fallback["source"] = "local-evidence-guard"
                return fallback

            if not cited_in_output:
                refs = " ".join(f"[log#{c['log_id']}]" for c in local["citations"][:2])
                summary_text = f"{summary_text} Evidence: {refs}."

            return {
                "incident_id": incident_id,
                "summary": summary_text,
                "root_cause_hypothesis": hyp_text,
                "recommended_actions": list(
                    parsed.get("recommended_actions", local["recommended_actions"])
                )[:4],
                "source": f"llm:{openai_model}",
                "confidence": max(local["confidence"], 0.85),
                "citations": local["citations"],
            }
    except Exception as exc:
        logger.warning("LLM RCA call failed (%s); using local-evidence fallback.", exc)
        return local
