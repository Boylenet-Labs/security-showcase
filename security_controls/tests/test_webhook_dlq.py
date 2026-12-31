"""Local, deterministic checks for the persistent webhook failure queue."""

import hashlib
import hmac
import http.client
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from security_controls import webhook_dlq as dlq
from security_controls.vault_crypto import (
    VaultDecryptionError,
    VaultFormatError,
    VaultPathError,
)

NOW = 1_700_049_600
URL = "https://synthetic.invalid/private-path"
BODY = b'{"synthetic":"body-only"}'
KEY = b"synthetic-only"


@pytest.fixture
def ledger(tmp_path):
    return dlq.WebhookDlqLedger(tmp_path / "queue.jsonl")


def enqueue(ledger, event="event", status=503, **kwargs):
    return dlq.enqueue_dead_letter(ledger, event, URL, BODY, status, now=NOW, **kwargs)


def source(record):
    return URL, BODY, KEY


def reply(status):
    def send(endpoint, body, headers):
        assert endpoint == URL and body == BODY
        assert dlq.verify_hmac_headers(KEY, body, headers)
        return dlq.DeliveryReceipt(headers["X-BD-Delivery-Id"], status)

    return send


def replay(ledger, transport=None, **kwargs):
    if transport is None:
        transport = reply(204)
    return dlq.replay_dlq_batch(ledger, source, transport, now=NOW + 100, **kwargs)


def test_round_trip_metadata_only(ledger):
    record = enqueue(ledger)
    assert dlq.WebhookDlqLedger(ledger.path).records() == [record]
    assert record.endpoint_hash == hashlib.sha256(URL.encode()).hexdigest()
    assert record.payload_digest == hashlib.sha256(BODY).hexdigest()
    assert record.http_status == 503 and record.attempts == 1
    assert NOW + 24 <= record.next_retry_at <= NOW + 36
    assert ledger.path.stat().st_mode & 0o077 == 0
    for value in (URL.encode(), b"body-only", KEY):
        assert value not in ledger.path.read_bytes()


def test_append_then_compact(ledger):
    enqueue(ledger)
    original = ledger.path.read_bytes()
    assert replay(ledger).resolved == 1
    assert ledger.path.read_bytes().startswith(original)
    assert len(ledger.path.read_bytes().splitlines()) == 2
    ledger.compact()
    assert json.loads(ledger.path.read_bytes())["resolved"] is True


def test_retention(tmp_path):
    queue = dlq.WebhookDlqLedger(tmp_path / "ledger", 2)
    for event in "abc":
        enqueue(queue, event)
    assert [r.event_id for r in queue.records()] == ["b", "c"]
    assert replay(queue).resolved == 2
    assert all(r.resolved for r in queue.records())
    assert len(queue.path.read_bytes().splitlines()) == 2


def test_compaction_failure_preserves_ledger(ledger, monkeypatch):
    enqueue(ledger)
    before = ledger.path.read_bytes()

    def fail(*args):
        raise OSError("synthetic failure")

    with monkeypatch.context() as patch:
        patch.setattr(dlq.os, "replace", fail)
        with pytest.raises(OSError):
            ledger.compact()
    assert ledger.path.read_bytes() == before
    assert list(ledger.path.parent.iterdir()) == [ledger.path]


def test_idempotency_conflict_and_distinct_endpoints(ledger):
    assert enqueue(ledger) == enqueue(ledger)
    with pytest.raises(ValueError):
        dlq.enqueue_dead_letter(ledger, "event", URL, b"other", 500)
    dlq.enqueue_dead_letter(ledger, "event", URL + "/two", BODY, 500)
    assert len(ledger.records()) == 2


def test_concurrent_append_and_replay(ledger):
    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(lambda n: enqueue(ledger, str(n % 8)), range(16)))
        assert len(ledger.records()) == 8
        results = list(pool.map(replay, [ledger, ledger]))
    assert sorted(r.resolved for r in results) == [0, 8]


@pytest.mark.parametrize(
    "bad", [b"{}", b"{}\n", b"[]\n", b"\xff\n", b'{"a":1,"a":1}\n', b"x" * 2049 + b"\n"]
)
def test_corruption_stops_entire_batch(ledger, bad):
    enqueue(ledger)
    data = ledger.path.read_bytes() + bad
    ledger.path.write_bytes(data)
    with pytest.raises(ValueError):
        replay(ledger, pytest.fail)
    with pytest.raises(ValueError):
        enqueue(ledger, "another")
    assert ledger.path.read_bytes() == data


@pytest.mark.parametrize(
    "changes",
    [
        {"next_retry_at": float("nan")},
        {"resolved": True},
        {"attempts": False},
        {"endpoint_hash": "invalid"},
        {"unexpected": "synthetic-only"},
        {"http_status": 403},
    ],
)
def test_invalid_record_refused(ledger, changes):
    enqueue(ledger)
    fields = json.loads(ledger.path.read_bytes())
    ledger.path.write_text(json.dumps(fields | changes) + "\n")
    with pytest.raises(ValueError) as error:
        replay(ledger)
    assert "synthetic-only" not in str(error.value)


def test_symlink_refused(ledger):
    target = ledger.path.with_suffix(".other")
    target.touch()
    ledger.path.symlink_to(target)
    with pytest.raises(OSError):
        enqueue(ledger)
    assert target.read_bytes() == b""


@pytest.mark.parametrize(
    "event", ["", "x\r", "a\nb", "x\u2028", "x" * 129, URL, None, b"x"]
)
def test_bad_identifier(ledger, event):
    with pytest.raises(ValueError):
        enqueue(ledger, event)
    assert not ledger.path.exists()


@pytest.mark.parametrize("status", [400, 401, 403, 404, 422])
def test_permanent_rejections_never_sent(ledger, status):
    record = enqueue(ledger, status=status)
    assert record.quarantined and record.next_retry_at is None
    assert replay(ledger, pytest.fail).selected == 0


@pytest.mark.parametrize("status", [0, 408, 429, 500, 503])
def test_attempt_boundary(status):
    assert not dlq.evaluate_poison_quarantine(status, 4).quarantined
    assert dlq.evaluate_poison_quarantine(status, 5).reason == "attempt_limit"
    assert dlq.evaluate_poison_quarantine(status, 6).quarantined


def test_backoff():
    assert [dlq.compute_dlq_backoff(i, jitter=0) for i in (1, 2, 3, 10**12)] == [
        30,
        60,
        120,
        3600,
    ]
    assert dlq.compute_dlq_backoff(1, rng=lambda: 0) == 24
    assert dlq.compute_dlq_backoff(1, rng=lambda: 1) == 36
    assert dlq.compute_dlq_backoff(10, cap_seconds=100, rng=lambda: 1) == 100


@pytest.mark.parametrize("bad", [0, -1, True, 2**100, float("inf"), float("nan"), "1"])
def test_invalid_attempts(bad):
    with pytest.raises(ValueError):
        dlq.compute_dlq_backoff(bad)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"cap_seconds": 0},
        {"base_seconds": -1},
        {"jitter": 1},
        {"rng": lambda: 1.1},
        {"jitter": float("nan")},
    ],
)
def test_bad_policy(kwargs):
    with pytest.raises(ValueError):
        dlq.compute_dlq_backoff(1, **kwargs)


def test_signature_envelope_and_constant_time(monkeypatch):
    headers = dlq.build_hmac_headers(KEY, BODY, "delivery", timestamp=NOW)
    expected = hmac.new(
        KEY, f"{NOW}.delivery.".encode() + BODY, hashlib.sha256
    ).hexdigest()
    assert headers["X-BD-Signature"] == "sha256=" + expected
    calls = []
    compare = hmac.compare_digest

    def spy(left, right):
        calls.append(True)
        return compare(left, right)

    with monkeypatch.context() as patch:
        patch.setattr(hmac, "compare_digest", spy)
        assert dlq.verify_hmac_headers(KEY, BODY, headers)
        assert not dlq.verify_hmac_headers(KEY, BODY + b"x", headers)
    assert len(calls) == 2


@pytest.mark.parametrize(
    "field", ["X-BD-Delivery-Id", "X-BD-Timestamp", "X-BD-Signature"]
)
def test_tampering_and_missing_headers(field):
    headers = dlq.build_hmac_headers(KEY, BODY, "one", timestamp=NOW)
    headers[field] += "1"
    assert not dlq.verify_hmac_headers(KEY, BODY, headers)
    del headers[field]
    assert not dlq.verify_hmac_headers(KEY, BODY, headers)


def test_dry_run_no_io_or_callbacks(ledger):
    def dry():
        return dlq.replay_dlq_batch(
            ledger, pytest.fail, pytest.fail, dry_run=True, now=NOW + 100
        )

    assert dry().selected == 0 and not ledger.path.exists()
    enqueue(ledger)
    before = ledger.path.read_bytes(), ledger.path.stat().st_mtime_ns
    assert dry() == dlq.ReplaySummary(1, 0, 0, 0, 0)
    assert before == (ledger.path.read_bytes(), ledger.path.stat().st_mtime_ns)
    assert replay(ledger).resolved == 1


def test_due_boundary_limit_and_no_redelivery(ledger):
    first = enqueue(ledger)
    assert dlq.replay_dlq_batch(ledger, source, pytest.fail, now=NOW).selected == 0
    enqueue(ledger, "two")
    result = dlq.replay_dlq_batch(
        ledger, source, reply(200), now=first.next_retry_at, limit=1
    )
    assert result.resolved == 1
    assert replay(ledger).resolved == 1
    assert replay(ledger, pytest.fail).selected == 0


@pytest.mark.parametrize(
    "data", [(URL, b"changed", KEY), (URL + "x", BODY, KEY), (URL, BODY, b"")]
)
def test_unavailable_source(ledger, data):
    record = enqueue(ledger)
    result = dlq.replay_dlq_batch(ledger, lambda r: data, pytest.fail, now=NOW + 100)
    assert result.unavailable == 1
    assert ledger.records() == [record]


def test_unmatched_success_receipt(ledger):
    enqueue(ledger)
    result = replay(ledger, lambda *args: dlq.DeliveryReceipt("different", 200))
    assert result.retried == 1
    (record,) = ledger.records()
    assert record.http_status == 0 and not record.resolved and record.attempts == 2
    assert record.next_retry_at > NOW + 100


def test_transport_error_is_redacted(ledger, caplog):
    enqueue(ledger, max_attempts=2)

    def fail(*args):
        raise TimeoutError(KEY.decode())

    result = replay(ledger, fail)
    assert result.quarantined == 1
    assert KEY.decode() not in repr(result) + caplog.text + ledger.path.read_text()
    assert replay(ledger, pytest.fail).selected == 0


def test_fresh_signatures_then_permanent_failure(ledger):
    enqueue(ledger)
    attempts = []

    def send(endpoint, body, headers):
        attempts.append(headers)
        return reply(429 if len(attempts) == 1 else 422)(endpoint, body, headers)

    assert replay(ledger, send).retried == 1
    assert dlq.replay_dlq_batch(ledger, source, send, now=NOW + 200).quarantined == 1
    for field in ("X-BD-Delivery-Id", "X-BD-Timestamp", "X-BD-Signature"):
        assert attempts[0][field] != attempts[1][field]
    assert ledger.records()[0].quarantined


def test_missing_source_does_not_starve_batch(ledger):
    enqueue(ledger, "missing")
    enqueue(ledger, "ready")

    def lookup(record):
        if record.event_id == "missing":
            raise LookupError("synthetic missing body")
        return source(record)

    result = dlq.replay_dlq_batch(ledger, lookup, reply(202), limit=1, now=NOW + 100)
    assert result.unavailable == 1 and result.resolved == 1
    assert [r.event_id for r in ledger.records() if r.resolved] == ["ready"]


def test_short_write_preserves_previous_entries(ledger, monkeypatch):
    original = enqueue(ledger)
    write = dlq.os.write
    with monkeypatch.context() as patch:
        patch.setattr(dlq.os, "write", lambda fd, data: write(fd, data[:8]))
        with pytest.raises(OSError):
            enqueue(ledger, "another")
    assert ledger.records() == [original]


def test_programming_errors_propagate_from_replay_callbacks(ledger):
    enqueue(ledger, "first")
    enqueue(ledger, "second")

    def buggy_resolve(record):
        raise AttributeError("unexpected bug in resolve")

    with pytest.raises(AttributeError, match="unexpected bug in resolve"):
        dlq.replay_dlq_batch(ledger, buggy_resolve, reply(200), now=NOW + 100)
    # Nothing was sent during resolve, so attempts stay unchanged.
    assert [r.attempts for r in ledger.records()] == [1, 1]

    sent = []

    def partial_buggy_transport(endpoint, body, headers):
        sent.append(headers["X-BD-Delivery-Id"])
        if len(sent) == 1:
            return dlq.DeliveryReceipt(headers["X-BD-Delivery-Id"], 204)
        raise AssertionError("unexpected bug in transport")

    with pytest.raises(AssertionError, match="unexpected bug in transport"):
        replay(ledger, partial_buggy_transport)
    by_id = {r.event_id: r for r in ledger.records()}
    # Record 1's resolution persists and record 2's ambiguous send records attempt+1/status=0.
    assert by_id["first"].resolved is True
    assert by_id["first"].attempts == 2
    assert by_id["second"].resolved is False
    assert by_id["second"].http_status == 0
    assert by_id["second"].attempts == 2
    assert by_id["second"].next_retry_at is not None


def test_http_exception_and_keyerror_in_transport_continue_batch(ledger):
    enqueue(ledger, "http-err")
    enqueue(ledger, "key-err")
    enqueue(ledger, "ok")
    calls = 0

    def flaky_transport(endpoint, body, headers):
        nonlocal calls
        calls += 1
        if calls == 1:
            raise http.client.IncompleteRead(b"partial")
        if calls == 2:
            raise KeyError("missing-response-field")
        return dlq.DeliveryReceipt(headers["X-BD-Delivery-Id"], 200)

    summary = replay(ledger, flaky_transport)
    assert summary == dlq.ReplaySummary(3, 1, 2, 0, 0)
    by_id = {r.event_id: r for r in ledger.records()}
    assert by_id["http-err"].http_status == 0 and by_id["http-err"].attempts == 2
    assert by_id["key-err"].http_status == 0 and by_id["key-err"].attempts == 2
    assert by_id["ok"].resolved is True


@pytest.mark.parametrize(
    "exc_factory",
    [
        lambda: VaultDecryptionError("synthetic decryption failure"),
        lambda: VaultFormatError("synthetic format failure"),
        lambda: VaultPathError("synthetic path failure"),
        lambda: sqlite3.OperationalError("synthetic database locked"),
        lambda: http.client.HTTPException("synthetic resolver http error"),
    ],
    ids=[
        "vault-decryption",
        "vault-format",
        "vault-path",
        "sqlite-operational",
        "http-exception",
    ],
)
def test_operational_resolve_errors_continue_batch(ledger, exc_factory):
    enqueue(ledger, "blocked")
    enqueue(ledger, "ready")

    def flaky_resolve(record):
        if record.event_id == "blocked":
            raise exc_factory()
        return source(record)

    summary = dlq.replay_dlq_batch(
        ledger, flaky_resolve, reply(202), limit=1, now=NOW + 100
    )
    assert summary == dlq.ReplaySummary(1, 1, 0, 0, 1)
    by_id = {r.event_id: r for r in ledger.records()}
    assert by_id["blocked"].resolved is False
    assert by_id["blocked"].attempts == 1
    assert by_id["blocked"].next_retry_at is not None
    assert by_id["ready"].resolved is True
    assert by_id["ready"].attempts == 2
