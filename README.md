# Boylenet Security Engineering Showcase

Curated public extract from Matthew Boyle's private security-tooling, CI infrastructure, and bare-metal systems repositories. Every Python module in this repository is self-contained (Python 3.12+ standard library only at runtime), paired with deterministic unit tests, and verified continuously on GitHub-hosted `ubuntu-latest` runners.

> **Engineering Workflow Note:** All modules here were developed and hardened under an AI-assisted engineering pipeline gated by mechanical verification rather than trust: RED-first reproduction tests, strict lint/warning-as-error checks (`ruff`, `pytest -W error`), fail-closed boundary validation, and cross-family adversarial review before promotion.

---

## Repository Architecture

```text
.
├── security_controls/          # Runtime DLP, token telemetry, rate pacing, webhook DLQ, backup GFS policy
│   └── tests/
├── ci_provenance/              # SHA-bound promotion receipts, container audit, Prometheus AST guard
│   └── tests/
├── kernel_rca/                 # Upstream Linux kernel xHCI DbC transfer-ring stall root-cause analysis
│   └── xhci-dbc-transfer-ring-stall.md
├── .github/
│   ├── scripts/opsec_hygiene_check.py
│   └── workflows/ci.yml        # GitHub-hosted ubuntu-latest CI (ruff, pytest, OPSEC scan, gitleaks)
└── pyproject.toml
```

---

## 1. Runtime & Application Security Controls (`security_controls/`)

| Module | Threat Model & Key Invariants | Tests |
|---|---|---|
| [`secret_dlp_registry.py`](security_controls/secret_dlp_registry.py) | **In-memory literal DLP scrubber.** Generates raw, URL-encoded (`quote`, `quote_plus`), Base64, and URL-safe Base64 variants per registered secret; merges overlapping lookahead spans longest-first so suffixes cannot leak; prevents label self-echo; locks only on writes/compilation so readers run lock-free on immutable snapshots. | [`test_secret_dlp_registry.py`](security_controls/tests/test_secret_dlp_registry.py) |
| [`token_lifecycle.py`](security_controls/token_lifecycle.py) | **Unverified JWT expiry telemetry.** Canonical unpadded Base64url round-trip validation; bounded token size (`8192 B`); strict rejection of JSON `NaN`/`Infinity` and boolean claims; redacts cookie names echoing any token prefix across the jar. *Explicitly never used for authentication.* | [`test_token_lifecycle.py`](security_controls/tests/test_token_lifecycle.py) |
| [`rate_adapter.py`](security_controls/rate_adapter.py) | **Per-domain AIMD rate-limit controller.** Thread-safe domain isolation; parses `Retry-After` (`delay-seconds` and RFC 7231 `HTTP-date`) and `RateLimit`/`X-RateLimit-*` structured quota windows; caps extreme waits (`MAX_RETRY_AFTER_S = 86400s`); falls back safely on `NaN`/`inf`/malformed inputs. | [`test_rate_adapter.py`](security_controls/tests/test_rate_adapter.py) |
| [`webhook_dlq.py`](security_controls/webhook_dlq.py) | **Encrypted-metadata-free persistent webhook DLQ.** Stores only SHA-256 endpoint/payload digests in `0600` JSONL logs under directory `flock`; refuses symlinks (`O_NOFOLLOW`) and duplicate JSON keys; enforces atomic `fsync` + `os.replace` compaction; quarantines permanent HTTP `4xx` poison pills; verifies constant-time HMAC-SHA256 replay envelopes (`X-BD-Timestamp`, `X-BD-Delivery-Id`, `X-BD-Signature`). | [`test_webhook_dlq.py`](security_controls/tests/test_webhook_dlq.py) |
| [`backup_alert_policy.py`](security_controls/backup_alert_policy.py) | **Credential-free backup alert routing & GFS pruning.** Hashes backup targets inside `InitVar` constructors so URIs/credentials never leave constructor scope; enforces monotonic clocks and strict JSON state deserialization; freezes all GFS pruning whenever zero `verified_good` snapshots exist. | [`test_backup_alert_policy.py`](security_controls/tests/test_backup_alert_policy.py) |

---

## 2. CI Supply-Chain Provenance & Observability Safety Gates (`ci_provenance/`)

| Module | Threat Model & Key Invariants | Tests |
|---|---|---|
| [`promotion_receipt.py`](ci_provenance/promotion_receipt.py) | **SHA-bound promotion receipt engine & offline CLI.** Binds `repo`, `pr_head_sha`, `base_sha`, `integration_sha`, `workflow_run_id`, `workflow_run_attempt`, `tested_commit_sha`, and `tested_tree_sha` (`verified_integration_tree` vs `pr_head_only`). Separates `executed_steps` from `skipped_steps` so green jobs that skipped tests fail `require_step_evidence=True`; isolates third-party advisory checks (e.g., `CodeRabbit`) so they can never waive first-party `github-actions` or required checks; rejects duplicate JSON keys and self-declared `--repair` waivers. | [`test_promotion_receipt.py`](ci_provenance/tests/test_promotion_receipt.py) |
| [`container_audit.py`](ci_provenance/container_audit.py) | **Offline container digest & registry conformance auditor.** Validates Compose/runtime SHA-256 pins, `OOMKilled`/restart loops, dangling image GiB limits, and retired registry hostnames in configs/probes without printing raw config contents. Publishes Prometheus textfile metrics atomically (`0644`, refusing symlinks and same-file input overwrites) with structural `bd_p3_ctrdig_scope_info` labels so image conformance is never conflated with service liveness. | [`test_container_audit.py`](ci_provenance/tests/test_container_audit.py) |
| [`prom_namespace_guard.py`](ci_provenance/prom_namespace_guard.py) | **Static AST + live Prometheus exposition guard.** Statically evaluates Python (`PyAnalyzer` with cycle-safe memoized binding evaluation) and POSIX shell scripts (`ShellAnalyzer`) to extract `.prom` write targets, derived histogram/summary/counter metric names, and malformed payloads before code lands; also validates live `node_exporter` textfile directories strictly against Prometheus 0.0.4 exposition rules (refusing FIFOs, dangling symlinks, CRLF, client timestamps, and duplicate series while redacting CLI/label values). | [`test_prom_namespace_guard.py`](ci_provenance/tests/test_prom_namespace_guard.py) |

---

## 3. Linux Kernel Root-Cause Analysis (`kernel_rca/`)

- **[`xhci-dbc-transfer-ring-stall.md`](kernel_rca/xhci-dbc-transfer-ring-stall.md)**: Root-cause analysis of an upstream Linux kernel `xhci_dbc` (`/dev/ttyDBC0`) regression introduced by commit `7ee645963075651d72f8d85bee428a9b7f1f148c` (*"usb: xhci: remove legacy 'num_trbs_free' tracking"*), where missing `dep->ring->dequeue` advancement wedges bulk transmission deterministically with `-EBUSY` after **254 TRBs (`260,096 B`)**. Covers deterministic paced reproducers, `dmesg`/`ftrace` verification, Link-TRB ring geometry, an interim BTF-checked `klp_xhci_dbc` livepatch mitigation, and the upstream bug report (`Reported-by: Matthew Boyle`, accepted by Mathias Nyman).

---

## Running Verification Locally

Requires Python `>= 3.12`, `pytest`, and `ruff`:

```bash
ruff check .
pytest -q
python .github/scripts/opsec_hygiene_check.py
```

In CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)), every push and pull request to `main` runs on `ubuntu-latest` and executes `ruff check .`, `pytest -q` (with warnings treated as errors), the repository OPSEC/symlink hygiene gate, and SHA-256-verified `gitleaks` scans across both the working tree and git history.

---

## License

[MIT](LICENSE)
