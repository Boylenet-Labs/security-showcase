"""Persistent webhook failures and synchronous, at-least-once batch replay.

Only opaque event IDs and delivery metadata belong in the ledger. Callers
supply the original destination and exact body at replay time. Use a private
local directory with advisory locking and atomic rename support.
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import math
import os
import random
import re
import sqlite3
import stat
import tempfile
import time
import uuid
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from security_controls.vault_crypto import VaultError

_PERMANENT = {400, 401, 403, 404, 422}
_DIGEST = re.compile("[0-9a-f]{64}")
_ID = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:-]{0,127}")
_RESOLVE_ERRORS = (
    VaultError,
    http.client.HTTPException,
    LookupError,
    OSError,
    RuntimeError,
    sqlite3.Error,
    TypeError,
    ValueError,
)
_TRANSPORT_ERRORS = (
    http.client.HTTPException,
    LookupError,
    OSError,
    RuntimeError,
    TypeError,
    ValueError,
)


def _integer(value: int, low: int = 1, high: int = 2**63 - 1) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError("invalid integer or out of range")
    return value


def _number(value: float) -> float:
    if type(value) not in (int, float) or not 0 <= value <= 2**53:
        raise ValueError("expected bounded nonnegative number")
    return float(value)


def _identifier(value: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ValueError("invalid opaque identifier")
    return value


@dataclass(frozen=True)
class QuarantineDecision:
    """A terminal failure has a stable, non-sensitive reason."""

    quarantined: bool
    reason: str | None = None


def evaluate_poison_quarantine(
    http_status: int, attempts: int, max_attempts: int = 5
) -> QuarantineDecision:
    """Status zero denotes a transport failure without an HTTP response."""
    if 0 < _integer(http_status, 0, 599) < 100:
        raise ValueError("invalid HTTP status")
    _integer(attempts)
    _integer(max_attempts)
    if http_status in _PERMANENT:
        return QuarantineDecision(True, "permanent_http")
    if attempts >= max_attempts:
        return QuarantineDecision(True, "attempt_limit")
    return QuarantineDecision(False)


def compute_dlq_backoff(
    attempts: int,
    *,
    base_seconds: float = 30,
    cap_seconds: float = 3600,
    jitter: float = 0.2,
    rng: Callable[[], float] = random.random,
) -> float:
    """Double from attempt one, with symmetric fractional jitter and a hard cap."""
    _integer(attempts)
    base, cap, spread = map(_number, (base_seconds, cap_seconds, jitter))
    if not base or not cap or spread >= 1:
        raise ValueError("invalid retry policy")
    sample = _number(rng()) if spread else 0.5
    if sample > 1:
        raise ValueError("invalid jitter sample")
    try:
        delay = math.ldexp(base, attempts - 1)
    except OverflowError:
        delay = cap
    return min(cap, min(delay, cap) * (1 + spread * (2 * sample - 1)))


@dataclass(frozen=True)
class DlqRecord:
    """One immutable version of a delivery, with retry time in Unix seconds."""

    event_id: str
    endpoint_hash: str
    payload_digest: str
    http_status: int
    attempts: int
    max_attempts: int
    next_retry_at: float | None
    resolved: bool = False

    @property
    def quarantined(self) -> bool:
        return (
            not self.resolved
            and evaluate_poison_quarantine(
                self.http_status, self.attempts, self.max_attempts
            ).quarantined
        )

    def __post_init__(self) -> None:
        _identifier(self.event_id)
        for digest in (self.endpoint_hash, self.payload_digest):
            if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
                raise ValueError("invalid digest")
        decision = evaluate_poison_quarantine(
            self.http_status, self.attempts, self.max_attempts
        )
        if type(self.resolved) is not bool or self.resolved != (
            200 <= self.http_status < 300
        ):
            raise ValueError("inconsistent receipt")
        if self.resolved or decision.quarantined:
            if self.next_retry_at is not None:
                raise ValueError("terminal delivery cannot be scheduled")
        else:
            if self.next_retry_at is None:
                raise ValueError("pending delivery requires next_retry_at")
            _number(self.next_retry_at)


def _digests(endpoint: str, payload: bytes) -> tuple[str, str]:
    if (
        not isinstance(endpoint, str)
        or not endpoint.strip()
        or not isinstance(payload, bytes)
    ):
        raise ValueError("expected endpoint and body bytes")
    return hashlib.sha256(endpoint.encode()).hexdigest(), hashlib.sha256(
        payload
    ).hexdigest()


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate ledger field")
    return fields


class WebhookDlqLedger:
    """Append versions, retaining the most recently updated deliveries on compaction."""

    def __init__(self, path: str | Path, max_records: int = 1000) -> None:
        self.path = Path(path).absolute()
        self.max_records = _integer(max_records)

    @contextmanager
    def _locked(self) -> Iterator[int]:
        # The directory inode survives compaction. No lock file on dry runs.
        import fcntl

        fd = os.open(self.path.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield fd
        finally:
            os.close(fd)

    def _read(self) -> tuple[list[DlqRecord], int]:
        latest: dict[tuple[str, str], DlqRecord] = {}
        count = 0
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return [], 0
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError("expected regular ledger")
            while line := stream.readline(2049):
                count += 1
                if len(line) > 2048 or not line.endswith(b"\n"):
                    raise ValueError("oversized or incomplete ledger entry")
                try:
                    fields = json.loads(line.decode(), object_pairs_hook=_unique_fields)
                    if fields.keys() != DlqRecord.__dataclass_fields__.keys():
                        raise ValueError
                    record = DlqRecord(**fields)
                except (AttributeError, TypeError, ValueError, RecursionError):
                    raise ValueError(f"invalid ledger entry at line {count}") from None
                key = record.event_id, record.endpoint_hash
                latest.pop(key, None)
                latest[key] = record
        return list(latest.values()), count

    def records(self) -> list[DlqRecord]:
        """Read the latest version per event and destination in update order."""
        with self._locked():
            return self._read()[0]

    @staticmethod
    def _line(record: DlqRecord) -> bytes:
        return (json.dumps(asdict(record), allow_nan=False) + "\n").encode()

    def _compact(self, directory: int, records: list[DlqRecord]) -> None:
        fd, name = tempfile.mkstemp(dir=self.path.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.writelines(map(self._line, records[-self.max_records :]))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(name, self.path)
            os.fsync(directory)
        finally:
            Path(name).unlink(missing_ok=True)

    def compact(self) -> None:
        """Atomically discard superseded versions and excess oldest entries."""
        with self._locked() as directory:
            self._compact(directory, self._read()[0])

    def _append(
        self, directory: int, record: DlqRecord, records: list[DlqRecord], count: int
    ) -> None:
        if count >= self.max_records:
            retained = [
                r
                for r in records
                if (r.event_id, r.endpoint_hash)
                != (record.event_id, record.endpoint_hash)
            ]
            self._compact(directory, [*retained, record])
            return
        data = self._line(record)
        fd = os.open(
            self.path, os.O_APPEND | os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600
        )
        try:
            previous_size = os.fstat(fd).st_size
            if os.write(fd, data) != len(data):
                os.ftruncate(fd, previous_size)
                os.fsync(fd)
                raise OSError("incomplete ledger append")
            os.fsync(fd)
        finally:
            os.close(fd)
        if not count:
            os.fsync(directory)


def enqueue_dead_letter(
    ledger: WebhookDlqLedger,
    event_id: str,
    endpoint: str,
    payload: bytes,
    http_status: int,
    attempts: int = 1,
    *,
    max_attempts: int = 5,
    now: float | None = None,
) -> DlqRecord:
    """Enqueue once per event and destination. Reject conflicting payloads."""
    endpoint_hash, digest = _digests(endpoint, payload)
    decision = evaluate_poison_quarantine(http_status, attempts, max_attempts)
    timestamp = _number(time.time() if now is None else now)
    retry = None if decision.quarantined else timestamp + compute_dlq_backoff(attempts)
    record = DlqRecord(
        event_id, endpoint_hash, digest, http_status, attempts, max_attempts, retry
    )
    with ledger._locked() as directory:
        records, count = ledger._read()
        for existing in records:
            if (existing.event_id, existing.endpoint_hash) == (event_id, endpoint_hash):
                if existing.payload_digest != digest:
                    raise ValueError("conflicting event payload")
                return existing
        ledger._append(directory, record, records, count)
    return record


def build_hmac_headers(
    secret: bytes, payload: bytes, delivery_id: str, *, timestamp: int | None = None
) -> dict[str, str]:
    """Construct an HMAC-SHA256 webhook signature envelope with a fresh delivery ID per attempt."""
    if not isinstance(secret, bytes) or not secret or not isinstance(payload, bytes):
        raise ValueError("expected nonempty key and body bytes")
    stamp = str(_integer(int(time.time()) if timestamp is None else timestamp, 0))
    message = f"{stamp}.{_identifier(delivery_id)}.".encode() + payload
    return {
        "Content-Type": "application/json",
        "X-BD-Timestamp": stamp,
        "X-BD-Delivery-Id": delivery_id,
        "X-BD-Signature": "sha256=" + hmac.digest(secret, message, "sha256").hex(),
    }


def verify_hmac_headers(
    secret: bytes, payload: bytes, headers: Mapping[str, str]
) -> bool:
    """Check envelope integrity. Timestamp freshness is a receiver policy."""
    try:
        stamp = headers["X-BD-Timestamp"]
        if not isinstance(stamp, str) or not re.fullmatch("0|[1-9][0-9]{0,18}", stamp):
            return False
        expected = build_hmac_headers(
            secret, payload, headers["X-BD-Delivery-Id"], timestamp=int(stamp)
        )
        return hmac.compare_digest(
            expected["X-BD-Signature"], headers["X-BD-Signature"]
        )
    except (KeyError, TypeError, ValueError):
        return False


@dataclass(frozen=True)
class DeliveryReceipt:
    """Trusted transport's HTTP result for this particular signed request."""

    delivery_id: str
    http_status: int


@dataclass(frozen=True)
class ReplaySummary:
    """Selected deliveries and their outcomes. Dry runs only count selected items."""

    selected: int
    resolved: int
    retried: int
    quarantined: int
    unavailable: int


def replay_dlq_batch(
    ledger: WebhookDlqLedger,
    resolve: Callable[[DlqRecord], tuple[str, bytes, bytes]],
    transport: Callable[[str, bytes, dict[str, str]], DeliveryReceipt],
    *,
    limit: int = 100,
    dry_run: bool = False,
    now: float | None = None,
) -> ReplaySummary:
    """Resolve (endpoint, body, key) only for due events and reconcile each receipt.

    Callbacks must use bounded timeouts and must not reenter the locked directory.
    Lookup failures matching ``(VaultError, http.client.HTTPException, LookupError,
    OSError, RuntimeError, sqlite3.Error, TypeError, ValueError)`` leave an item pending
    without consuming the transport limit; transport failures matching
    ``(http.client.HTTPException, LookupError, OSError, RuntimeError, TypeError, ValueError)``
    and invalid receipts count as ambiguous failures without stopping the batch. Any other
    ``Exception`` from ``transport`` still records an ambiguous attempt before propagating so
    backoff/quarantine remain truthful. Dry runs estimate selection before lookup.
    """
    _integer(limit)
    if type(dry_run) is not bool:
        raise ValueError("invalid dry_run flag")
    resolved = retried = quarantined = unavailable = 0
    with ledger._locked() as directory:
        records, count = ledger._read()
        cutoff = _number(time.time() if now is None else now)
        due = [
            r
            for r in records
            if r.next_retry_at is not None and r.next_retry_at <= cutoff
        ]
        if dry_run:
            return ReplaySummary(min(limit, len(due)), 0, 0, 0, 0)
        selected = 0
        for record in due:
            if selected == limit:
                break
            delivery_id = uuid.uuid4().hex
            try:
                endpoint, body, key = resolve(record)
                if _digests(endpoint, body) != (
                    record.endpoint_hash,
                    record.payload_digest,
                ):
                    raise ValueError("source mismatch")
                stamp = int(time.time() if now is None else cutoff)
                headers = build_hmac_headers(key, body, delivery_id, timestamp=stamp)
            except _RESOLVE_ERRORS:
                unavailable += 1
                continue
            selected += 1
            status = 0
            unexpected_error: Exception | None = None
            try:
                receipt = transport(endpoint, body, headers)
                if (
                    not isinstance(receipt, DeliveryReceipt)
                    or receipt.delivery_id != delivery_id
                ):
                    raise ValueError("unmatched delivery receipt")
                status = _integer(receipt.http_status, 100, 599)
            except _TRANSPORT_ERRORS:
                status = 0
            except Exception as exc:
                # Always persist the ambiguous attempt before re-raising so a failing
                # record cannot leave its send unrecorded or head-of-line block replays.
                status = 0
                unexpected_error = exc
            attempts = record.attempts + 1
            success = 200 <= status < 300
            retry = None
            if success:
                resolved += 1
            elif evaluate_poison_quarantine(
                status, attempts, record.max_attempts
            ).quarantined:
                quarantined += 1
            else:
                retried += 1
                retry = (time.time() if now is None else cutoff) + compute_dlq_backoff(
                    attempts
                )
            updated = replace(
                record,
                attempts=attempts,
                http_status=status,
                resolved=success,
                next_retry_at=retry,
            )
            ledger._append(directory, updated, records, count)
            records.remove(record)
            records.append(updated)
            count = min(count + 1, ledger.max_records)
            if unexpected_error is not None:
                raise unexpected_error
    return ReplaySummary(selected, resolved, retried, quarantined, unavailable)
