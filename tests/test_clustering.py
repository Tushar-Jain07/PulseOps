"""Tests for deterministic stack-trace normalization and duplicate error clustering."""

from app.clustering import build_error_fingerprint, normalize_text


def test_normalize_text_strips_volatile_tokens():
    raw_a = (
        "Failed order 12345 for customer 550e8400-e29b-41d4-a716-446655440000 "
        "from 10.0.4.12:5432 at 2026-12-23T10:15:20Z ptr 0xdeadbeef"
    )
    raw_b = (
        "Failed order 99881 for customer 111e8400-e29b-41d4-a716-446655449999 "
        "from 10.0.9.44:5432 at 2026-12-23T11:22:01Z ptr 0xabc123"
    )
    assert normalize_text(raw_a) == normalize_text(raw_b)


def test_fingerprint_groups_duplicate_stack_traces():
    trace_1 = (
        "Traceback (most recent call last):\n"
        '  File "/srv/app/services/billing.py", line 219, in authorize\n'
        "    intent_id = response['data']['stripe_intent_id']\n"
        "KeyError: 'stripe_intent_id' (req_id=aaaa1111)"
    )
    trace_2 = (
        "Traceback (most recent call last):\n"
        '  File "/srv/app/services/billing.py", line 219, in authorize\n'
        "    intent_id = response['data']['stripe_intent_id']\n"
        "KeyError: 'stripe_intent_id' (req_id=bbbb2222)"
    )
    fp1, sig1, title1 = build_error_fingerprint("payments-api", 500, "charge failed id=1", trace_1)
    fp2, sig2, _ = build_error_fingerprint("payments-api", 500, "charge failed id=999", trace_2)
    assert fp1 == fp2
    assert sig1 == sig2
    assert "KeyError" in title1
    assert "billing.py:authorize" in title1


def test_fingerprint_separates_distinct_services():
    fp1, _, _ = build_error_fingerprint("payments-api", 500, "Timeout connecting to db")
    fp2, _, _ = build_error_fingerprint("orders-api", 500, "Timeout connecting to db")
    assert fp1 != fp2
