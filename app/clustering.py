"""Deterministic error normalization and SHA-256 stack-trace fingerprinting.

Collapses thousands of noisy duplicate error events (differing only in UUIDs, IDs,
IPs, memory addresses, timestamps, or line numbers) into actionable incidents.
"""

import hashlib
import re

_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_KV_ID_RE = re.compile(
    r"\b(trace|req_id|req|request_id|customer|customer_id|order_id|query_id|conn_id|user|user_id)=[A-Za-z0-9_-]+\b",
    re.IGNORECASE,
)
_HEX_RE = re.compile(r"\b0x[0-9a-fA-F]+\b")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b")
_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\b")
_PATH_ID_RE = re.compile(r"(/)[0-9a-fA-F]{16,}\b|(/)\d+")
_QUOTED_TOKEN_RE = re.compile(r"(['\"])[A-Za-z0-9_-]{12,}\1")
_FLOAT_RE = re.compile(r"\b\d+\.\d+(?:ms|s|MB|GB|%)?\b")
_INT_RE = re.compile(r"\b\d+\b")
_LINE_NO_RE = re.compile(r"line \d+", re.IGNORECASE)
_WHITESPACE_RE = re.compile(r"\s+")
_FRAME_RE = re.compile(r'File "([^"]+)", line \d+, in ([A-Za-z0-9_<>]+)')
_EXC_LINE_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Timeout|Failure)):?\s*(.*)$")


def normalize_text(text: str) -> str:
    """Strip volatile tokens from a log message or stack frame so duplicates match."""
    cleaned = _ISO_TS_RE.sub("<TS>", text)
    cleaned = _UUID_RE.sub("<UUID>", cleaned)
    cleaned = _KV_ID_RE.sub(lambda m: f"{m.group(1)}=<ID>", cleaned)
    cleaned = _HEX_RE.sub("<ADDR>", cleaned)
    cleaned = _IP_RE.sub("<IP>", cleaned)
    cleaned = _PATH_ID_RE.sub(lambda m: f"{m.group(1) or m.group(2)}<ID>", cleaned)
    cleaned = _LINE_NO_RE.sub("line <N>", cleaned)
    cleaned = _QUOTED_TOKEN_RE.sub("<TOKEN>", cleaned)
    cleaned = _FLOAT_RE.sub("<NUM>", cleaned)
    cleaned = _INT_RE.sub("<NUM>", cleaned)
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()
    return cleaned


def extract_stack_signature(stack_trace: str | None) -> tuple[str, str]:
    """Extract normalized exception type + top application frame from a traceback."""
    if not stack_trace:
        return "", ""

    lines = [ln.strip() for ln in stack_trace.splitlines() if ln.strip()]
    frames = _FRAME_RE.findall(stack_trace)
    top_frame = ""
    if frames:
        # Prefer last frame (closest to failure point), keep basename only
        filename, func = frames[-1]
        short_file = filename.replace("\\", "/").split("/")[-1]
        top_frame = f"{short_file}:{func}"

    exc_type = ""
    if lines:
        last_line = lines[-1]
        m = _EXC_LINE_RE.match(last_line)
        if m:
            exc_type = m.group(1)
        else:
            exc_type = normalize_text(last_line)[:80]

    return exc_type, top_frame


def build_error_fingerprint(
    service: str,
    status_code: int,
    message: str,
    stack_trace: str | None = None,
) -> tuple[str, str, str]:
    """Return (fingerprint_sha256, normalized_signature, human_title)."""
    exc_type, top_frame = extract_stack_signature(stack_trace)
    norm_msg = normalize_text(message)[:160]

    # Group 5xx / error classes together when they share the same exception & top frame
    if exc_type and top_frame:
        sig = f"{service}|{exc_type}|{top_frame}"
        title = f"{service}: {exc_type} in {top_frame}"
    elif exc_type:
        sig = f"{service}|{exc_type}|{norm_msg}"
        title = f"{service}: {exc_type} — {norm_msg[:80]}"
    else:
        sig = f"{service}|{status_code}|{norm_msg}"
        title = f"{service}: HTTP {status_code} — {norm_msg[:80] or 'Unhandled error'}"

    digest = hashlib.sha256(sig.encode("utf-8")).hexdigest()[:24]
    return digest, sig, title[:200]


def is_error_event(status_code: int, level: str) -> bool:
    return status_code >= 500 or level.upper() in {"ERROR", "CRITICAL"}
