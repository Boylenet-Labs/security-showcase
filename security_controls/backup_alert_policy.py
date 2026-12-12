"""In-memory backup alert and retention policies. No delivery or deletion I/O."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import InitVar, asdict, dataclass, field
from datetime import UTC, datetime
from typing import Literal

Severity = Literal["WARN", "CRITICAL"]
_CRITICAL = {
    "checksum_mismatch",
    "corrupt_archive",
    "corrupt_restore",
    "corrupt_restore_test",
}
_WARN = {"missing_offsite_copy", "stale_rpo"}
_CHANNELS = ("webhook", "email", "desktop")


def _count(value: int, minimum: int = 0) -> None:
    if type(value) is not int or value < minimum:
        raise ValueError(f"expected integer >= {minimum}")


@dataclass(frozen=True)
class BackupVerifyEvent:
    """One observation. Use a stable target alias across credential rotations.

    Only the fingerprint survives construction. The verifier supplies stale_rpo
    when its age limit is exceeded, and resolved=True on recovery of that code.
    """

    backup_target: InitVar[str]
    failure_code: str = field(repr=False)
    critical: bool = False
    resolved: bool = False
    target_id: str = field(init=False)

    def __post_init__(self, backup_target: str) -> None:
        if not isinstance(backup_target, str) or not backup_target.strip():
            raise ValueError("missing backup target")
        if (
            type(self.failure_code) is not str
            or self.failure_code not in _CRITICAL | _WARN
        ):
            raise ValueError("unknown verification outcome")
        if type(self.critical) is not bool or type(self.resolved) is not bool:
            raise ValueError("expected boolean flags")
        object.__setattr__(
            self, "target_id", hashlib.sha256(backup_target.encode()).hexdigest()
        )


def classify_backup_failure(event: BackupVerifyEvent) -> Severity | None:
    """Return the severity floor, or None for a confirmed recovery."""
    if event.resolved:
        return None
    if event.critical or event.failure_code in _CRITICAL:
        return "CRITICAL"
    return "WARN"


@dataclass(frozen=True)
class BackupAlertEnvelope:
    """Channel payload containing only controlled values and a target fingerprint."""

    channel: str
    target_id: str
    failure_code: str
    severity: Severity


@dataclass(frozen=True)
class EscalationDecision:
    """Result for one observation, including suppressed misses."""

    event: BackupVerifyEvent
    dispatch: bool
    severity: Severity | None
    consecutive_misses: int


def route_backup_alert(
    source: BackupVerifyEvent | EscalationDecision,
    channels: Iterable[str] = _CHANNELS,
) -> tuple[BackupAlertEnvelope, ...]:
    """Fan out once per requested channel, respecting suppression and escalation."""
    if isinstance(source, EscalationDecision):
        if not source.dispatch:
            return ()
        event = source.event
        severity = source.severity
    else:
        event = source
        severity = classify_backup_failure(event)
    if severity is None:
        return ()
    selected = tuple(channels)
    if any(
        type(channel) is not str or channel not in _CHANNELS for channel in selected
    ):
        raise ValueError("unsupported backup alert channel")
    return tuple(
        BackupAlertEnvelope(channel, event.target_id, event.failure_code, severity)
        for channel in dict.fromkeys(selected)
    )


@dataclass(frozen=True)
class _Incident:
    misses: int
    last_seen: int
    last_sent: int
    severity: Severity

    def __post_init__(self) -> None:
        _count(self.misses, 1)
        _count(self.last_sent)
        _count(self.last_seen, self.last_sent)
        if self.severity not in ("WARN", "CRITICAL"):
            raise ValueError("invalid incident severity")


@dataclass
class AlertCooldownState:
    """Open incidents for a single writer. Persist between runs with to_json."""

    _incidents: dict[str, _Incident] = field(default_factory=dict, init=False)

    def to_json(self) -> str:
        """Serialize without raw backup locations."""
        return json.dumps(asdict(self)["_incidents"], sort_keys=True)

    @classmethod
    def from_json(cls, data: str) -> AlertCooldownState:
        """Reject malformed state instead of silently resetting cooldowns."""
        rows = json.loads(data)
        if not isinstance(rows, dict):
            raise ValueError("expected incident mapping")
        state = cls()
        for key, row in rows.items():
            code, _, digest = key.partition(":")
            if code not in _CRITICAL | _WARN or not re.fullmatch(
                "[0-9a-f]{64}", digest
            ):
                raise ValueError("invalid incident key")
            if not isinstance(row, dict) or row.keys() != {
                "misses",
                "last_seen",
                "last_sent",
                "severity",
            }:
                raise ValueError("invalid incident fields")
            incident = _Incident(**row)
            if code in _CRITICAL and incident.severity != "CRITICAL":
                raise ValueError("invalid severity for integrity failure")
            state._incidents[key] = incident
        return state


def evaluate_alert_dispatch(
    event: BackupVerifyEvent,
    state: AlertCooldownState,
    *,
    now: int,
    cooldown_seconds: int = 3600,
    escalate_after: int = 3,
) -> EscalationDecision:
    """Update state using epoch seconds. Critical severity sticks until recovery."""
    _count(now)
    _count(cooldown_seconds)
    _count(escalate_after, 1)
    key = f"{event.failure_code}:{event.target_id}"
    prior = state._incidents.get(key)
    if prior and now < prior.last_seen:
        raise ValueError("out-of-order verification")
    severity = classify_backup_failure(event)
    if severity is None:
        state._incidents.pop(key, None)
        return EscalationDecision(event, False, None, 0)

    misses = prior.misses + 1 if prior else 1
    if misses >= escalate_after or (prior and prior.severity == "CRITICAL"):
        severity = "CRITICAL"
    dispatch = (
        prior is None
        or severity != prior.severity
        or now - prior.last_sent >= cooldown_seconds
    )
    last_sent = now if dispatch or prior is None else prior.last_sent
    state._incidents[key] = _Incident(misses, now, last_sent, severity)
    return EscalationDecision(event, dispatch, severity, misses)


@dataclass(frozen=True)
class BackupSnapshot:
    """Snapshot metadata for one backup stream. IDs must be opaque and unique."""

    snapshot_id: str
    created_at: datetime
    verified_good: bool

    def __post_init__(self) -> None:
        if not isinstance(self.snapshot_id, str) or not self.snapshot_id.strip():
            raise ValueError("missing snapshot ID")
        if (
            not isinstance(self.created_at, datetime)
            or self.created_at.utcoffset() is None
        ):
            raise ValueError("expected timezone-aware snapshot time")
        if type(self.verified_good) is not bool:
            raise ValueError("expected boolean verification result")


@dataclass(frozen=True)
class GfsRetentionPolicy:
    """Number of most recent populated UTC buckets to retain per tier."""

    hourly: int = 24
    daily: int = 7
    weekly: int = 4
    monthly: int = 12

    def __post_init__(self) -> None:
        for limit in (self.hourly, self.daily, self.weekly, self.monthly):
            _count(limit)


@dataclass(frozen=True)
class GfsPrunePlan:
    """Disjoint snapshot IDs in newest-first order."""

    keep: tuple[str, ...]
    prune: tuple[str, ...]


def plan_gfs_pruning(
    snapshots: Iterable[BackupSnapshot], policy: GfsRetentionPolicy
) -> GfsPrunePlan:
    """Keep newest per bucket plus newest good. Without a good copy retain all.

    Weeks begin Monday. Larger IDs win exact timestamp ties.
    """
    ordered = sorted(
        snapshots,
        key=lambda s: (s.created_at.astimezone(UTC), s.snapshot_id),
        reverse=True,
    )
    ids = tuple(s.snapshot_id for s in ordered)
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate snapshot ID")
    latest_good = next((s.snapshot_id for s in ordered if s.verified_good), None)
    if latest_good is None:
        return GfsPrunePlan(ids, ())

    keep = {latest_good}
    limits = (policy.hourly, policy.daily, policy.weekly, policy.monthly)
    seen: list[set[tuple[int, ...]]] = [set() for _ in limits]
    for snapshot in ordered:
        stamp = snapshot.created_at.astimezone(UTC)
        hour = (stamp.year, stamp.month, stamp.day, stamp.hour)
        buckets = (hour, hour[:3], stamp.isocalendar()[:2], hour[:2])
        for bucket, used, limit in zip(buckets, seen, limits, strict=True):
            if len(used) < limit and bucket not in used:
                used.add(bucket)
                keep.add(snapshot.snapshot_id)
    return GfsPrunePlan(
        tuple(i for i in ids if i in keep),
        tuple(i for i in ids if i not in keep),
    )
