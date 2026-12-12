# Boylenet Security Engineering Showcase

## Start Here (2-Minute Reviewer Path)

1. **Upstream Linux Kernel `xHCI DbC` Transfer-Ring Stall RCA** — [`kernel_rca/xhci-dbc-transfer-ring-stall.md`](kernel_rca/xhci-dbc-transfer-ring-stall.md)  
   Root-cause isolation of a deterministic `-EBUSY` transfer-ring wedge after 254 bulk TRBs (`260,096 B`) in Linux `xhci_dbc` (`/dev/ttyDBC0`). Credited `Reported-by: Matthew Boyle` in Linux xHCI maintainer Mathias Nyman's fix that reached the Linux USB testing tree (`usb-testing`): [upstream patch thread](https://lore-kernel.gnuweeb.org/stable/20261211171122.1099419-1-mathias.nyman%40linux.intel.com/T/).
2. **Incident-Diagnostics Secret Redaction Example** — [`security_controls/tests/test_secret_dlp_registry.py#L11-L29`](security_controls/tests/test_secret_dlp_registry.py#L11-L29)  
   Shows how runtime credentials (including URL-encoded and Base64 variants) are scrubbed across incident diagnostics an operator or response team might share, without echoing raw values into text output, `repr()`, or registry telemetry.

I defined the threat models and fail-closed security invariants across these modules, reproduced and validated the live bare-metal Linux kernel and hardware behavior, and enforced the CI verification gates. This repository is a curated, standalone public extract from my private security-tooling, CI infrastructure, and systems repositories (see [`ARCHITECTURE.md`](ARCHITECTURE.md) for the layered defense-in-depth topology).

---

## Repository Layout

```text
.
├── ARCHITECTURE.md             # Layered defense-in-depth topology & Mermaid diagram
├── security_controls/          # Runtime DLP, URL/SSRF guard, AES-GCM vault, header audit, ReDoS guard, etc.
│   └── tests/
├── containment/                # AppArmor 4.0 confinement profile & hardened bubblewrap sandbox builder/auditor
│   └── tests/
├── ci_provenance/              # SHA-bound promotion receipts, container audit, Prometheus AST guard
│   └── tests/
├── kernel_rca/                 # Upstream Linux kernel xHCI DbC transfer-ring stall root-cause analysis
│   └── xhci-dbc-transfer-ring-stall.md
├── .github/
│   ├── scripts/opsec_hygiene_check.py
│   └── workflows/ci.yml        # GitHub-hosted ubuntu-latest CI (ruff, pytest, OPSEC scan, gitleaks --redact=100)
└── pyproject.toml
```

---

## 1. Runtime & Application Security Controls (`security_controls/`)

| Module | Threat Model & Key Invariants | Tests |
|---|---|---|
| [`route_header_audit.py`](security_controls/route_header_audit.py) | **HTTP response-header, CSP, CORS & cookie posture auditor.** Inspects route header specs and statically parses Flask `after_request` AST hooks for required defensive headers (`CSP`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`); rejects wildcard/credential CORS leaks; audits `HttpOnly`/`Secure`/`SameSite`/`__Host-` cookie flags; redacts credential-bearing headers to `hash8:<8-hex>`; fails closed with score `0` on unparseable inputs. | [`test_route_header_audit.py`](security_controls/tests/test_route_header_audit.py) |
| [`url_secret_boundary.py`](security_controls/url_secret_boundary.py) | **URL credential boundary redactor & DNS-rebinding-safe SSRF egress guard.** Masks URL `userinfo@` and sensitive query parameters (`X-Amz-Signature`, `SAMLResponse`, nested `access_token`) across raw, JSON-escaped, and multi-layer percent-encoded URLs in linear time; validates outbound HTTP(S) targets by rejecting smuggling/obfuscated IPv4 literals, inspecting IPv6-embedded IPv4 tunnels, checking all DNS A/AAAA answers, and pinning vetted IPs. | [`test_url_secret_boundary.py`](security_controls/tests/test_url_secret_boundary.py) |
| [`vault_crypto.py`](security_controls/vault_crypto.py) | **Authenticated secret-vault envelope (`AES-256-GCM` + `scrypt`).** Derives 256-bit keys with bounded `scrypt` parameters; encrypts secrets with fresh CSPRNG 96-bit nonces and schema+key AAD binding to stop cross-key ciphertext transplants; provides constant-time passphrase verifier checks (`hmac.compare_digest`); writes `0600` files atomically while refusing symlinks and weak file permissions. | [`test_vault_crypto.py`](security_controls/tests/test_vault_crypto.py) |
| [`secret_dlp_registry.py`](security_controls/secret_dlp_registry.py) | **In-memory literal DLP scrubber.** Generates raw, URL-encoded (`quote`, `quote_plus`), Base64, and URL-safe Base64 variants per registered secret; merges overlapping lookahead spans longest-first so suffixes cannot leak; prevents label self-echo; locks only on writes/compilation so readers run lock-free on immutable snapshots. | [`test_secret_dlp_registry.py`](security_controls/tests/test_secret_dlp_registry.py) |
| [`redaction_timing.py`](security_controls/redaction_timing.py) | **ReDoS & linear CPU scaling verification harness.** Uses `time.thread_time()` with equal batch sizing and thread-CPU/wall-time ceilings to detect quadratic backtracking regressions without flaky shared-CI preemption noise; verified with quadratic/slow-CPU positive controls against `secret_dlp_registry` and `url_secret_boundary`. | [`test_redaction_timing.py`](security_controls/tests/test_redaction_timing.py) |
| [`token_lifecycle.py`](security_controls/token_lifecycle.py) | **Unverified JWT expiry telemetry.** Canonical unpadded Base64url round-trip validation; bounded token size (`8192 B`); strict rejection of JSON `NaN`/`Infinity` and boolean claims; redacts cookie names echoing any token prefix across the jar. *Explicitly never used for authentication.* | [`test_token_lifecycle.py`](security_controls/tests/test_token_lifecycle.py) |
| [`rate_adapter.py`](security_controls/rate_adapter.py) | **Per-domain AIMD rate-limit controller.** Thread-safe domain isolation; parses `Retry-After` (`delay-seconds` and RFC 7231 `HTTP-date`) and `RateLimit`/`X-RateLimit-*` structured quota windows; caps extreme waits (`MAX_RETRY_AFTER_S = 86400s`); falls back safely on `NaN`/`inf`/malformed inputs. | [`test_rate_adapter.py`](security_controls/tests/test_rate_adapter.py) |
| [`webhook_dlq.py`](security_controls/webhook_dlq.py) | **Encrypted-metadata-free persistent webhook DLQ.** Stores only SHA-256 endpoint/payload digests in `0600` JSONL logs under directory `flock`; refuses symlinks (`O_NOFOLLOW`) and duplicate JSON keys; enforces atomic `fsync` + `os.replace` compaction; quarantines permanent HTTP `4xx` poison pills; verifies constant-time HMAC-SHA256 replay envelopes (`X-BD-Timestamp`, `X-BD-Delivery-Id`, `X-BD-Signature`). | [`test_webhook_dlq.py`](security_controls/tests/test_webhook_dlq.py) |
| [`backup_alert_policy.py`](security_controls/backup_alert_policy.py) | **Credential-free backup alert routing & GFS pruning.** Hashes backup targets inside `InitVar` constructors so URIs/credentials never leave constructor scope; enforces monotonic clocks and strict JSON state deserialization; freezes all GFS pruning whenever zero `verified_good` snapshots exist. | [`test_backup_alert_policy.py`](security_controls/tests/test_backup_alert_policy.py) |

---

## 2. Workload Containment (`containment/`)

| Artifact | Threat Model & Key Invariants | Tests |
|---|---|---|
| [`apparmor-sandbox.profile`](containment/apparmor-sandbox.profile) | **AppArmor 4.0 narrow confinement profile for `/usr/bin/bwrap`.** Preserves `kernel.apparmor_restrict_unprivileged_userns=1` host-wide while confining `bwrap` with read-only OS trees, ephemeral scratch dirs, and explicit `deny` rules for `/etc/shadow`, `~/.ssh`, `~/.gnupg`, `~/.aws`, and vault files. | [`test_bwrap_sandbox.py`](containment/tests/test_bwrap_sandbox.py) |
| [`bwrap_sandbox.py`](containment/bwrap_sandbox.py) | **Hardened `bubblewrap` command builder & profile/command policy auditor.** Enforces `--unshare-all`, `--die-with-parent`, `--new-session`, `--clearenv`, `--ro-bind` rootfs subtrees, `--` flag separation, symlink/traversal refusal, and sensitive host-path deny-lists; fails closed on profile or argv policy drift. | [`test_bwrap_sandbox.py`](containment/tests/test_bwrap_sandbox.py) |

---

## 3. CI Supply-Chain Provenance & Observability Safety Gates (`ci_provenance/`)

| Module | Threat Model & Key Invariants | Tests |
|---|---|---|
| [`promotion_receipt.py`](ci_provenance/promotion_receipt.py) | **SHA-bound promotion receipt engine & offline CLI.** Binds `repo`, `pr_head_sha`, `base_sha`, `integration_sha`, `workflow_run_id`, `workflow_run_attempt`, `tested_commit_sha`, and `tested_tree_sha` (`verified_integration_tree` vs `pr_head_only`). Separates `executed_steps` from `skipped_steps` so green jobs that skipped tests fail `require_step_evidence=True`; isolates third-party advisory checks (e.g., `CodeRabbit`) so they can never waive first-party `github-actions` or required checks; rejects duplicate JSON keys and self-declared `--repair` waivers. | [`test_promotion_receipt.py`](ci_provenance/tests/test_promotion_receipt.py) |
| [`container_audit.py`](ci_provenance/container_audit.py) | **Offline container digest & registry conformance auditor.** Validates Compose/runtime SHA-256 pins, `OOMKilled`/restart loops, dangling image GiB limits, and retired registry hostnames in configs/probes without printing raw config contents. Publishes Prometheus textfile metrics atomically (`0644`, refusing symlinks and same-file input overwrites) with structural `bd_p3_ctrdig_scope_info` labels so image conformance is never conflated with service liveness. | [`test_container_audit.py`](ci_provenance/tests/test_container_audit.py) |
| [`prom_namespace_guard.py`](ci_provenance/prom_namespace_guard.py) | **Static AST + live Prometheus exposition guard.** Statically evaluates Python (`PyAnalyzer` with cycle-safe memoized binding evaluation) and POSIX shell scripts (`ShellAnalyzer`) to extract `.prom` write targets, derived histogram/summary/counter metric names, and malformed payloads before code lands; also validates live `node_exporter` textfile directories strictly against Prometheus 0.0.4 exposition rules (refusing FIFOs, dangling symlinks, CRLF, client timestamps, and duplicate series while redacting CLI/label values). | [`test_prom_namespace_guard.py`](ci_provenance/tests/test_prom_namespace_guard.py) |

---

## 4. Linux Kernel Root-Cause Analysis (`kernel_rca/`)

- **[`xhci-dbc-transfer-ring-stall.md`](kernel_rca/xhci-dbc-transfer-ring-stall.md)**: Root-cause analysis of an upstream Linux kernel `xhci_dbc` (`/dev/ttyDBC0`) regression introduced by commit `7ee645963075651d72f8d85bee428a9b7f1f148c` (*"usb: xhci: remove legacy 'num_trbs_free' tracking"*), where missing `dep->ring->dequeue` advancement wedges bulk transmission deterministically with `-EBUSY` after **254 TRBs (`260,096 B`)**. Covers deterministic paced reproducers, `dmesg`/`ftrace` verification, Link-TRB ring geometry, an interim BTF-checked `klp_xhci_dbc` livepatch mitigation, and the upstream bug report (`Reported-by: Matthew Boyle`; fix reached `usb-testing`).

---

## Engineering Workflow & Verification

All modules here were developed and hardened under an AI-assisted engineering pipeline gated by mechanical verification rather than trust: RED-first reproduction tests, strict lint/warning-as-error checks (`ruff`, `pytest -W error`), fail-closed boundary validation, linear-time CPU scaling checks against ReDoS, and independent cross-family adversarial review before promotion.

### Running Verification Locally

Requires Python `>= 3.12`, `cryptography`, `pytest`, and `ruff`:

```bash
ruff check .
pytest -q
python .github/scripts/opsec_hygiene_check.py
```

In CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)), every push and pull request to `main` runs on GitHub-hosted `ubuntu-latest` (Python 3.12) and executes `ruff check .`, `pytest -q` (with warnings treated as errors), the repository OPSEC/symlink hygiene gate, and SHA-256-verified `gitleaks` (`--redact=100`) scans across both the working tree and git history.

---

## License

[MIT](LICENSE)
