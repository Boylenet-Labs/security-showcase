"""Behavioral checks for backup routing, cooldowns and retention."""

import json
from dataclasses import asdict
from datetime import UTC, datetime, timedelta, timezone

import pytest

from security_controls.backup_alert_policy import (
    AlertCooldownState,
    BackupSnapshot,
    BackupVerifyEvent,
    GfsPrunePlan,
    GfsRetentionPolicy,
    classify_backup_failure,
    evaluate_alert_dispatch,
    plan_gfs_pruning,
    route_backup_alert,
)

WARN = BackupVerifyEvent("alpha", "stale_rpo")
BAD = BackupVerifyEvent("alpha", "checksum_mismatch")
ZERO = GfsRetentionPolicy(0, 0, 0, 0)
NOON = datetime(2025, 1, 1, 12, tzinfo=UTC)


@pytest.mark.parametrize(
    "code",
    [
        "checksum_mismatch",
        "corrupt_archive",
        "corrupt_restore",
        "corrupt_restore_test",
    ],
)
def test_integrity_failure_is_immediately_critical(code):
    event = BackupVerifyEvent("alpha", code)
    assert classify_backup_failure(event) == "CRITICAL"
    assert all(a.severity == "CRITICAL" for a in route_backup_alert(event))
    assert evaluate_alert_dispatch(event, AlertCooldownState(), now=0).dispatch


@pytest.mark.parametrize("code", ["stale_rpo", "missing_offsite_copy"])
def test_warning_envelopes(code):
    event = BackupVerifyEvent("beta", code)
    alerts = route_backup_alert(event)
    assert [a.channel for a in alerts] == ["webhook", "email", "desktop"]
    for alert in alerts:
        assert alert.target_id == event.target_id
        assert alert.failure_code == code
        assert alert.severity == "WARN"


def test_channel_order_and_deduplication():
    alerts = route_backup_alert(BAD, ["desktop", "email", "desktop"])
    assert [a.channel for a in alerts] == ["desktop", "email"]


def test_empty_selection():
    assert route_backup_alert(BAD, []) == ()


def test_unknown_channel_rejects_entire_batch():
    with pytest.raises(ValueError):
        route_backup_alert(BAD, ["webhook", "unknown"])


def test_unknown_code_does_not_echo_input():
    with pytest.raises(ValueError) as exc:
        BackupVerifyEvent("alpha", "SYNTHETIC_PRIVATE_TEXT")
    assert "SYNTHETIC_PRIVATE_TEXT" not in str(exc.value)


def test_blank_target():
    with pytest.raises(ValueError):
        BackupVerifyEvent(" ", "stale_rpo")


def test_non_boolean_recovery_cannot_clear_incident():
    with pytest.raises(ValueError):
        BackupVerifyEvent("alpha", "stale_rpo", resolved="false")


def test_bucket_credentials_and_file_tokens_never_leave_event_constructor():
    target = "s3://FAKE_USER:FAKE_PASSWORD@demo.invalid/file?token=FAKE_FILE_TOKEN"
    event = BackupVerifyEvent(target, "corrupt_archive")
    state = AlertCooldownState()
    decision = evaluate_alert_dispatch(event, state, now=0)
    payload = json.dumps([asdict(a) for a in route_backup_alert(decision)])
    assert event.target_id in payload and event.target_id in state.to_json()
    for marker in ("FAKE_USER", "FAKE_PASSWORD", "FAKE_FILE_TOKEN", "demo.invalid"):
        assert marker in target
        assert marker not in payload + repr(decision) + repr(state) + state.to_json()


def test_cooldown_boundary_uses_last_send():
    state = AlertCooldownState()
    assert evaluate_alert_dispatch(BAD, state, now=0).dispatch
    suppressed = evaluate_alert_dispatch(BAD, state, now=3599)
    assert not suppressed.dispatch
    assert route_backup_alert(suppressed) == ()
    assert evaluate_alert_dispatch(BAD, state, now=3600).dispatch


def test_zero_cooldown():
    state = AlertCooldownState()
    for _ in range(2):
        assert evaluate_alert_dispatch(WARN, state, now=0, cooldown_seconds=0).dispatch


def test_target_and_code_independence():
    state = AlertCooldownState()
    for event in (WARN, BAD, BackupVerifyEvent("beta", "stale_rpo")):
        decision = evaluate_alert_dispatch(event, state, now=10)
        assert decision.dispatch and decision.consecutive_misses == 1
    assert not evaluate_alert_dispatch(WARN, state, now=11).dispatch


def test_threshold_counts_suppressed_misses_and_restarts_cooldown():
    state = AlertCooldownState()
    decisions = [
        evaluate_alert_dispatch(WARN, state, now=t) for t in (0, 1, 2, 3600, 3602)
    ]
    assert [d.dispatch for d in decisions] == [True, False, True, False, True]
    assert decisions[2].consecutive_misses == 3
    assert route_backup_alert(decisions[2])[0].severity == "CRITICAL"


def test_immediate_threshold():
    result = evaluate_alert_dispatch(
        WARN, AlertCooldownState(), now=0, escalate_after=1
    )
    assert result.dispatch and result.severity == "CRITICAL"


def test_explicit_upgrade_bypasses_cooldown_only_once():
    state = AlertCooldownState()
    high = BackupVerifyEvent("alpha", "stale_rpo", critical=True)
    for t, event in enumerate((WARN, high, WARN, high)):
        result = evaluate_alert_dispatch(event, state, now=t, escalate_after=10)
        assert result.dispatch == (t < 2)
        assert result.severity == ("WARN" if t == 0 else "CRITICAL")


def test_recovery_clears_only_matching_key():
    state = AlertCooldownState()
    evaluate_alert_dispatch(WARN, state, now=0)
    evaluate_alert_dispatch(BAD, state, now=0)
    recovery = BackupVerifyEvent("alpha", "stale_rpo", resolved=True)
    assert route_backup_alert(recovery) == ()
    result = evaluate_alert_dispatch(recovery, state, now=1)
    assert not result.dispatch and result.consecutive_misses == 0
    assert not evaluate_alert_dispatch(BAD, state, now=2).dispatch
    fresh = evaluate_alert_dispatch(WARN, state, now=2)
    assert fresh.dispatch and fresh.consecutive_misses == 1


def test_json_round_trip_preserves_window():
    state = AlertCooldownState()
    evaluate_alert_dispatch(WARN, state, now=0)
    restored = AlertCooldownState.from_json(state.to_json())
    assert restored == state
    assert not evaluate_alert_dispatch(WARN, restored, now=1).dispatch
    assert evaluate_alert_dispatch(WARN, restored, now=2).severity == "CRITICAL"


def test_clock_rollback_after_suppression_preserves_state():
    state = AlertCooldownState()
    for t in (10, 20):
        evaluate_alert_dispatch(WARN, state, now=t)
    before = state.to_json()
    with pytest.raises(ValueError):
        evaluate_alert_dispatch(WARN, state, now=15)
    assert before == state.to_json()


@pytest.mark.parametrize(
    "options",
    [
        {"now": -1},
        {"now": True},
        {"now": 0, "cooldown_seconds": -1},
        {"now": 0, "escalate_after": 0},
    ],
)
def test_invalid_dispatch_settings(options):
    with pytest.raises(ValueError):
        evaluate_alert_dispatch(WARN, AlertCooldownState(), **options)


@pytest.mark.parametrize("data", ["{", "[]", '{"invalid":{}}'])
def test_malformed_state(data):
    with pytest.raises(ValueError):
        AlertCooldownState.from_json(data)


@pytest.mark.parametrize(
    "field,value",
    [
        ("severity", "WARN"),
        ("last_seen", 0),
        ("misses", False),
        ("extra", 3),
    ],
)
def test_invalid_incident(field, value):
    state = AlertCooldownState()
    evaluate_alert_dispatch(BAD, state, now=10)
    rows = json.loads(state.to_json())
    next(iter(rows.values()))[field] = value
    with pytest.raises(ValueError):
        AlertCooldownState.from_json(json.dumps(rows))


def snap(name, hours=0, good=True):
    return BackupSnapshot(name, NOON - timedelta(hours=hours), good)


def test_empty_inventory():
    assert plan_gfs_pruning([], ZERO) == GfsPrunePlan((), ())


def test_no_verified_copy_freezes_pruning():
    rows = [snap("old", 1, False), snap("new", 0, False)]
    assert plan_gfs_pruning(rows, ZERO) == GfsPrunePlan(("new", "old"), ())


def test_sole_verified_copy_survives_newer_unverified():
    rows = [snap("old", 500, True), snap("new", 0, False), snap("mid", 1, False)]
    policy = GfsRetentionPolicy(1, 0, 0, 0)
    assert plan_gfs_pruning(rows, policy) == GfsPrunePlan(("new", "old"), ("mid",))


def test_zero_limits_keep_latest_good_only():
    rows = [snap("old", 3), snap("good", 1), snap("new", 0, False)]
    assert plan_gfs_pruning(rows, ZERO) == GfsPrunePlan(("good",), ("new", "old"))


@pytest.mark.parametrize(
    "tier,offset",
    [
        ("hourly", 1),
        ("daily", 13),
        ("weekly", 61),
        ("monthly", 13),
    ],
)
def test_calendar_bucket_boundaries(tier, offset):
    limits = dict(hourly=0, daily=0, weekly=0, monthly=0)
    limits[tier] = 2
    rows = [snap("a", -0.5), snap("b", offset - 1), snap("c", offset), snap("d", 10000)]
    assert plan_gfs_pruning(rows, GfsRetentionPolicy(**limits)) == GfsPrunePlan(
        ("a", "c"), ("b", "d")
    )


def test_union_of_tiers_is_order_independent():
    rows = [
        snap("a"),
        snap("b", 1),
        snap("c", 24),
        snap("d", 120),
        snap("e", 800),
        snap("f", 1600),
    ]
    expected = GfsPrunePlan(("a", "b", "c", "d", "e"), ("f",))
    for source in (rows, reversed(rows)):
        assert plan_gfs_pruning(source, GfsRetentionPolicy(2, 2, 2, 3)) == expected


def test_equal_instants_in_different_zones_use_id_tiebreak():
    local = NOON.astimezone(timezone(timedelta(hours=-5)))
    rows = [BackupSnapshot("a", local, True), snap("z")]
    assert plan_gfs_pruning(rows, GfsRetentionPolicy()) == GfsPrunePlan(("z",), ("a",))


def test_duplicate_id_rejected():
    with pytest.raises(ValueError):
        plan_gfs_pruning([snap("a"), snap("a", 1)], ZERO)


@pytest.mark.parametrize("limit", [-1, True, 1.5])
def test_invalid_retention(limit):
    with pytest.raises(ValueError):
        GfsRetentionPolicy(monthly=limit)


def test_naive_time_rejected():
    with pytest.raises(ValueError):
        BackupSnapshot("a", NOON.replace(tzinfo=None), True)


def test_truthy_string_cannot_authorize_pruning():
    with pytest.raises(ValueError):
        BackupSnapshot("a", NOON, "false")
