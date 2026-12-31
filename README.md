# Boylenet Security Engineering Showcase

[![CI](https://github.com/Boylenet-Labs/security-showcase/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Boylenet-Labs/security-showcase/actions/workflows/ci.yml?query=branch%3Amain)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Curated public extract of security controls, host/sandbox containment policies, CI supply-chain provenance gates, and a Linux kernel `xhci_dbc` root-cause investigation. See [`.github/workflows/ci.yml`](.github/workflows/ci.yml) for live GitHub Actions status on `main` (release `v1.0.1`; verified `main` [`17b94ed0`](https://github.com/Boylenet-Labs/security-showcase/tree/17b94ed04051216b2040dd0e0a1daa0095c29b20): [`592 passed`](https://github.com/Boylenet-Labs/security-showcase/actions/runs/52633587233) in CI, `verify-benchmarks` run [`52633587100`](https://github.com/Boylenet-Labs/security-showcase/actions/runs/52633587100)) and [`ARCHITECTURE.md`](ARCHITECTURE.md) for how these modules fit into a defense-in-depth topology.

Part of [Boylenet Labs](https://github.com/Boylenet-Labs) · [Engineering portfolio](https://boylenet-labs.github.io/portfolio.html) · [Project page](https://boylenet-labs.github.io/projects/security-showcase.html) · [Engineering case studies](https://boylenet-labs.github.io/case-studies/index.html) · [Synthetic RMF ConMon case study](https://boylenet-labs.github.io/case-studies/rmf-conmon-assurance/)

---

## Two-Minute Evaluation Path

### Step 0 — Reproducible Clean-Install Verification (Python `>= 3.12`)

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements-ci.txt
.venv/bin/ruff check .
.venv/bin/pytest -q
.venv/bin/python .github/scripts/opsec_hygiene_check.py
```

### Four Core Examples (Decision, Evidence, Verification Command)

1. **Runtime Secret Redaction & ReDoS CPU-Scaling Guard (`security_controls/`)**
   - **Engineering decision:** Pre-compile longest-first regex alternations over raw, URL-encoded (`quote`, `quote_plus`), and Base64 variants on immutable snapshots (and gate scanners with `time.thread_time()` equal-batch CPU scaling assertions) instead of decoding untrusted diagnostics in-place or risking quadratic backtracking.
   - **Evidence:** [`security_controls/secret_dlp_registry.py`](security_controls/secret_dlp_registry.py), [`security_controls/tests/test_secret_dlp_registry.py#L11-L29`](security_controls/tests/test_secret_dlp_registry.py#L11-L29), and [`security_controls/tests/test_redaction_timing.py`](security_controls/tests/test_redaction_timing.py).
   - **Verify:**
     ```bash
     .venv/bin/pytest -q security_controls/tests/test_secret_dlp_registry.py security_controls/tests/test_redaction_timing.py
     ```

2. **Narrow AppArmor Userns Containment & `bwrap` Policy Auditor (`containment/`)**
   - **Engineering decision:** Keep `kernel.apparmor_restrict_unprivileged_userns=1` enforced host-wide and grant `userns` only to a narrow `/usr/bin/bwrap` reference template denying `/etc/shadow`, `~/.ssh`, `~/.gnupg`, `~/.aws`, and vault files (non-executable `rwkl` scratch dirs), enforcing fail-closed profile-mutant detection (including bare-`x` rejection) and `--unshare-all`/`--clearenv`/symlink refusal in Python. Reference template; syntax-verified with `apparmor_parser` in CI; not loaded into kernel on hosted CI runners.
   - **Evidence:** [`containment/apparmor-sandbox.profile`](containment/apparmor-sandbox.profile), [`containment/bwrap_sandbox.py`](containment/bwrap_sandbox.py), and [`containment/tests/test_bwrap_sandbox.py`](containment/tests/test_bwrap_sandbox.py).
   - **Verify:**
     ```bash
     .venv/bin/pytest -q containment/tests/test_bwrap_sandbox.py
     ```

3. **SHA-Bound CI Promotion Receipts (`ci_provenance/`)**
   - **Engineering decision:** Treat promotion receipts as untrusted input: bind `pr_head_sha`, `base_sha`, `integration_sha`, and `tested_tree_sha`, separate `executed_steps` from `skipped_steps` so green jobs that skipped test steps fail `require_step_evidence=True`, and isolate third-party advisory checks so they can never waive required first-party checks.
   - **Evidence:** [`ci_provenance/promotion_receipt.py`](ci_provenance/promotion_receipt.py) and [`ci_provenance/tests/test_promotion_receipt.py`](ci_provenance/tests/test_promotion_receipt.py).
   - **Verify:**
     ```bash
     .venv/bin/pytest -q ci_provenance/tests/test_promotion_receipt.py
     ```

4. **Upstream Linux Kernel `xHCI DbC` Transfer-Ring Stall RCA (`kernel_rca/`)**
   - **Engineering decision:** Isolate the deterministic `-EBUSY` stall at `254 × 1024 B = 260,096 B` using paced `2 ms` (`~4 Mbps`) writes to rule out USB bus congestion before tracing the missing `dep->ring->dequeue` advancement introduced by upstream commit `7ee645963075`.
   - **Evidence:** [`kernel_rca/xhci-dbc-transfer-ring-stall.md`](kernel_rca/xhci-dbc-transfer-ring-stall.md), [Kernel Bugzilla `#222348`](https://bugzilla.kernel.org/show_bug.cgi?id=222348), and [`07c25043b233`](https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/usb.git/commit/?id=07c25043b233834ee0c407f41875161f4fea1bb6) (`usb-testing` / `usb-next`).
   - **Verify (public upstream commit check; no special hardware required):**
     ```bash
     curl -fsSL "https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/usb.git/patch/?id=07c25043b233834ee0c407f41875161f4fea1bb6" | grep -E "^Subject:|^Reported-by:|^Closes:|^Fixes:|ring->dequeue"
     ```

---

## Attribution, Scope & Evidence Boundaries

To keep public claims strictly aligned with what an external reviewer can verify:

Matthew Boyle directs the work, reviews it and is responsible for the results. AI tools assist with implementation, testing and documentation.

- **Kernel Investigation (`kernel_rca/`):**
  - *Personal observations (Matthew Boyle):* Bare-metal Arrow Lake PCH xHCI (`0000:80:14.0`) reproduction on Ubuntu 26.04 `7.0.0-44-generic` / `7.0.0-48-generic`, paced `2 ms` isolation of the 254-TRB stall, private `dmesg`/`ftrace` tracing, [Bugzilla `#222348`](https://bugzilla.kernel.org/show_bug.cgi?id=222348) report with initial `req->trb + 1` patch attachments, and a private interim `klp_xhci_dbc` livepatch workaround (raw kernel traces and private livepatch source are not shipped in this repository).
  - *AI assistance:* AI assistants helped verify ring-wrapping arithmetic, inspect upstream kernel source paths, and draft/edit documentation; all hardware reproduction, kernel tracing, Bugzilla reporting, and mailing-list correspondence were executed and verified directly by the author.
  - *Community & maintainer contributions:* Michał Pecio triaged Bugzilla `#222348` and directed submission to `linux-usb`; Linux xHCI maintainer Mathias Nyman authored [`07c25043b233834ee0c407f41875161f4fea1bb6`](https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/usb.git/commit/?id=07c25043b233834ee0c407f41875161f4fea1bb6) (`Reported-by: Matthew Boyle`, implementing `xhci_dma_to_trb()` lookup in `dbc_handle_xfer_event()`); Greg Kroah-Hartman reviewed `v1`, requested a `usb-testing` rebase, and merged `v2` into `usb-testing` and `usb-next`.
  - *Status and remaining uncertainty:* As checked on 2026-12-29, [`07c25043b233`](https://github.com/torvalds/linux/commit/07c25043b233834ee0c407f41875161f4fea1bb6) is in `torvalds/linux` mainline. It is not in the `v7.4` tag, no `v7.5` tag existed, and this showcase does not claim that any stable or distribution release carries it. Bugzilla `#222348` still shows `NEW`, and this showcase does not claim independent hardware re-testing of Mathias Nyman's `v2` commit.

- **Promotion Evidence (`ci_provenance/`):**
  - *Verifiable here:* Offline Python receipt verification, digest/restart conformance checks, static AST/shell Prometheus checks, and public repository CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)).
  - *AI assistance & human ownership:* Threat models and fail-closed verification criteria were defined by the author; AI coding tools assisted with implementation, refactoring, and adversarial test cases gated by `ruff`, `pytest -W error`, and human/review checks.
  - *Scope limits:* Modules in this extract run offline against synthetic JSON/filesystem fixtures rather than live GitHub branch-protection APIs, container daemons, or Prometheus collectors (`container_audit.py` explicitly emits `checks_service_availability=false`).

- **Public Control Tests (`security_controls/` & `containment/`):**
  - *Verifiable here:* Deterministic unit tests, negative controls, thread-safety tests, `assert_linear_cpu` ReDoS scaling tests, AppArmor profile mutation tests, and `bwrap` argv validation using synthetic data, RFC 5737 documentation IPs, and `.invalid` domains.
  - *AI assistance & scope limits:* AI tools assisted with authoring modules and negative-control test suites under human threat-model review; `containment/apparmor-sandbox.profile` is a reference template, syntax-verified with `apparmor_parser` in CI and not loaded into kernel on hosted CI runners. Tests otherwise run purely in user-space Python without invoking live `bwrap` user-namespace syscalls, live DNS/HTTP egress, or external KMS/HSM backends.

---

## Repository Layout

```text
.
├── ARCHITECTURE.md             # Layered defense-in-depth topology & scope boundaries
├── pyproject.toml              # Package metadata, dev extras, pytest/ruff configuration
├── requirements-ci.txt         # Pinned, SHA-256 hash-verified verification lockfile (Python >= 3.12)
├── security_controls/          # Runtime DLP, URL/SSRF guard, AES-GCM vault, header audit, ReDoS guard, etc.
│   └── tests/
├── containment/                # AppArmor 4.0 confinement profile & hardened bubblewrap sandbox builder/auditor
│   └── tests/
├── ci_provenance/              # SHA-bound promotion receipts, container audit, Prometheus AST guard
│   └── tests/
├── kernel_rca/                 # Upstream Linux kernel xHCI DbC transfer-ring stall root-cause analysis
│   └── xhci-dbc-transfer-ring-stall.md
└── .github/
    ├── scripts/opsec_hygiene_check.py
    └── workflows/ci.yml        # GitHub-hosted ubuntu-latest CI (ruff, pytest, OPSEC scan, gitleaks --redact=100)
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
| [`webhook_dlq.py`](security_controls/webhook_dlq.py) | **Digest-only persistent webhook DLQ.** Stores only SHA-256 endpoint/payload digests in `0600` JSONL logs under directory `flock`; refuses symlinks (`O_NOFOLLOW`) and duplicate JSON keys; enforces atomic `fsync` + `os.replace` compaction; quarantines permanent HTTP `4xx` poison pills; verifies constant-time HMAC-SHA256 replay envelopes (`X-BD-Timestamp`, `X-BD-Delivery-Id`, `X-BD-Signature`). | [`test_webhook_dlq.py`](security_controls/tests/test_webhook_dlq.py) |
| [`backup_alert_policy.py`](security_controls/backup_alert_policy.py) | **Credential-free backup alert routing & GFS pruning.** Hashes backup targets inside `InitVar` constructors so URIs/credentials never leave constructor scope; enforces monotonic clocks and strict JSON state deserialization; freezes all GFS pruning whenever zero `verified_good` snapshots exist. | [`test_backup_alert_policy.py`](security_controls/tests/test_backup_alert_policy.py) |

---

## 2. Workload Containment (`containment/`)

| Artifact | Threat Model & Key Invariants | Tests |
|---|---|---|
| [`apparmor-sandbox.profile`](containment/apparmor-sandbox.profile) | **Reference template; syntax-verified with `apparmor_parser` in CI; not loaded into kernel on hosted CI runners.** AppArmor 4.0 narrow confinement template for `/usr/bin/bwrap` keeping `kernel.apparmor_restrict_unprivileged_userns=1` enabled host-wide, with read-only OS trees, non-executable (`W^X`, `rwkl`) ephemeral scratch dirs, and explicit `deny` rules for `/etc/shadow`, `~/.ssh`, `~/.gnupg`, `~/.aws`, and vault files. | [`test_bwrap_sandbox.py`](containment/tests/test_bwrap_sandbox.py) |
| [`bwrap_sandbox.py`](containment/bwrap_sandbox.py) | **Hardened `bubblewrap` command builder & profile/command policy auditor.** Enforces `--unshare-all`, `--die-with-parent`, `--new-session`, `--clearenv`, `--ro-bind` rootfs subtrees, `--` flag separation, symlink/traversal refusal, and sensitive host-path deny-lists; fails closed on profile or argv policy drift. | [`test_bwrap_sandbox.py`](containment/tests/test_bwrap_sandbox.py) |

---

## 3. CI Supply-Chain Provenance & Observability Safety Gates (`ci_provenance/`)

| Module | Threat Model & Key Invariants | Tests |
|---|---|---|
| [`promotion_receipt.py`](ci_provenance/promotion_receipt.py) | **SHA-bound promotion receipt engine & offline CLI.** Binds `repo`, `pr_head_sha`, `base_sha`, `integration_sha`, `workflow_run_id`, `workflow_run_attempt`, `tested_commit_sha`, and `tested_tree_sha` (`verified_integration_tree` vs `pr_head_only`). Separates `executed_steps` from `skipped_steps` so green jobs that skipped tests fail `require_step_evidence=True`; isolates third-party advisory checks (e.g., `CodeRabbit`) so they can never waive first-party `github-actions` or required checks; rejects duplicate JSON keys and self-declared `--repair` waivers. | [`test_promotion_receipt.py`](ci_provenance/tests/test_promotion_receipt.py) |
| [`container_audit.py`](ci_provenance/container_audit.py) | **Offline container digest & registry conformance auditor.** Validates Compose/runtime SHA-256 pins, `OOMKilled`/restart loops, dangling image GiB limits, and retired registry hostnames in supplied JSON fixtures without printing raw config contents. Publishes Prometheus textfile metrics atomically (`0644`, refusing symlinks and same-file input overwrites) with `bd_p3_ctrdig_scope_info` metadata (`checks_service_availability="false"`). | [`test_container_audit.py`](ci_provenance/tests/test_container_audit.py) |
| [`prom_namespace_guard.py`](ci_provenance/prom_namespace_guard.py) | **Static AST + Prometheus 0.0.4 exposition guard.** Statically evaluates Python (`PyAnalyzer` with cycle-safe memoized binding evaluation) and POSIX shell scripts (`ShellAnalyzer`) to extract `.prom` write targets, derived histogram/summary/counter metric names, and malformed payloads; also validates `node_exporter` textfile directories strictly against Prometheus 0.0.4 exposition rules (refusing FIFOs, dangling symlinks, CRLF, client timestamps, and duplicate series while redacting CLI/label values). | [`test_prom_namespace_guard.py`](ci_provenance/tests/test_prom_namespace_guard.py) |

---

## 4. Linux Kernel Root-Cause Analysis (`kernel_rca/`)

- **[`xhci-dbc-transfer-ring-stall.md`](kernel_rca/xhci-dbc-transfer-ring-stall.md)**: Root-cause analysis of an upstream Linux kernel `xhci_dbc` (`/dev/ttyDBC0`) regression introduced by commit [`7ee645963075651d72f8d85bee428a9b7f1f148c`](https://github.com/torvalds/linux/commit/7ee645963075651d72f8d85bee428a9b7f1f148c) (*"usb: xhci: remove legacy 'num_trbs_free' tracking"*), where missing `dep->ring->dequeue` advancement wedges bulk transmission deterministically with `-EBUSY` after **254 TRBs (`260,096 B`)**. Documents the paced reproducer, `dmesg`/`ftrace` methodology, Link-TRB ring geometry, Kernel Bugzilla [`#222348`](https://bugzilla.kernel.org/show_bug.cgi?id=222348), and Mathias Nyman's fix [`07c25043b233`](https://git.kernel.org/pub/scm/linux/kernel/git/gregkh/usb.git/commit/?id=07c25043b233834ee0c407f41875161f4fea1bb6) (`usb-testing` / `usb-next`, `Reported-by: Matthew Boyle`, [in mainline](https://github.com/torvalds/linux/commit/07c25043b233834ee0c407f41875161f4fea1bb6), not in the `v7.4` tag).

---

## Reproducible Verification & Refreshing Pins

### Local Clean-Venv Run

Direct runtime and verification dependencies are declared in [`pyproject.toml`](pyproject.toml) (`dependencies` + `[project.optional-dependencies].dev`) and locked with exact versions and SHA-256 wheel/source hashes in [`requirements-ci.txt`](requirements-ci.txt) for Python `>= 3.12`:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements-ci.txt
.venv/bin/ruff check .
.venv/bin/pytest -q
.venv/bin/python .github/scripts/opsec_hygiene_check.py
```

### Refreshing Pinned Dependencies

When updating dependency constraints in [`pyproject.toml`](pyproject.toml) or refreshing pinned versions in [`requirements-ci.txt`](requirements-ci.txt):

```bash
uv pip compile --upgrade pyproject.toml --extra dev --universal --generate-hashes -o requirements-ci.txt
```

Re-run the full clean-venv verification (`ruff check .`, `pytest -q`, `python .github/scripts/opsec_hygiene_check.py`, and `gitleaks` if installed) after any refresh.

### Continuous Integration

In [`.github/workflows/ci.yml`](.github/workflows/ci.yml), every push and pull request targeting `main` runs on GitHub-hosted `ubuntu-latest` (Python 3.12), installs the hash-verified environment from [`requirements-ci.txt`](requirements-ci.txt), and executes `ruff check .`, non-loading `apparmor_parser -Q -K -S` syntax validation (plus a bare-`x` negative control), `pytest -q` (with `filterwarnings = ["error"]`), the OPSEC/symlink/commit-metadata hygiene gate, and SHA-256-verified `gitleaks` (`--redact=100`) scans over both the working tree and git history.

---

## 5. Companion Public Boylenet Repositories

Other public [Boylenet Labs](https://github.com/Boylenet-Labs) repositories. Their claims and limits are stated in each one; CI here does not verify them.

- **Networking:** [`usbc-net`](https://github.com/Boylenet-Labs/usbc-net) (host-to-host networking over USB-C; extends `kernel_rca/`) · [`multipath`](https://github.com/Boylenet-Labs/multipath) (Linux MPTCP scheduling across unequal links)
- **AI inference and GPU:** [`turing`](https://github.com/Boylenet-Labs/turing) (inference kernels and benchmarks for NVIDIA Turing GPUs) · [`fabric`](https://github.com/Boylenet-Labs/fabric) (distributed LLM inference and KV-cache compression) · [`triad`](https://github.com/Boylenet-Labs/triad) (concurrent workloads across CPU, integrated GPU and NPU)
- **Systems and orchestration:** [`atlas`](https://github.com/Boylenet-Labs/atlas) (hardware capability and topology profiler) · [`boylenet-ecosystem`](https://github.com/Boylenet-Labs/boylenet-ecosystem) (shared contracts and adapters; safety gates are simulation only) · [`grid`](https://github.com/Boylenet-Labs/grid) (power-aware compute admission; simulation only) · [`thermal-digital-twin`](https://github.com/Boylenet-Labs/thermal-digital-twin) (two-node RC thermal model; simulation only)
- **Testing and research:** [`bench`](https://github.com/Boylenet-Labs/bench) (benchmark receipt validation and statistics) · [`flight-recorder`](https://github.com/Boylenet-Labs/flight-recorder) (offline telemetry timeline and incident replay) · [`frontier-50`](https://github.com/Boylenet-Labs/frontier-50) (offline research prototypes; simulation only) · [`silicon-research`](https://github.com/Boylenet-Labs/silicon-research) (GPU and CPU research bundles, including disconfirmed results) · [`publications`](https://github.com/Boylenet-Labs/publications) (research articles with receipts and verification suites)
- **Organization:** [`showcase-kit`](https://github.com/Boylenet-Labs/showcase-kit) (ecosystem showcase and schema tour) · [`.github`](https://github.com/Boylenet-Labs/.github) (organization profile and benchmark methodology) · [`Boylenet-Labs.github.io`](https://github.com/Boylenet-Labs/Boylenet-Labs.github.io) (source of the public site)

Overview: [engineering portfolio](https://boylenet-labs.github.io/portfolio.html) · [project page](https://boylenet-labs.github.io/projects/security-showcase.html) · [engineering case studies (9)](https://boylenet-labs.github.io/case-studies/index.html).

---

## Unified Threat Matrix & NIST SP 800-53 Rev. 5 Quick Mapping

Summary mapping of shipped defensive modules only (for the full control table, open gaps `POAM-001`..`POAM-004`, and continuous-monitoring table, see [`docs/ASSURANCE_CASE_WORKED_EXAMPLE.md`](docs/ASSURANCE_CASE_WORKED_EXAMPLE.md); this mapping is an illustrative engineering reference, **not** an ATO or compliance certification):

| Threat Scenario | Primary Control Response | NIST SP 800-53 Rev. 5 | Repository Evidence & Boundary |
|---|---|---|---|
| **SSRF / DNS rebinding / URL secret leaks** | Canonicalize before policy check, block obfuscated/private literals, pin vetted IPs, redact `userinfo@` & sensitive query params | `SC-7`, `SI-10`, `SI-11` | [`url_secret_boundary.py`](security_controls/url_secret_boundary.py) (offline unit tests with mocked DNS; no live egress) |
| **Secret exposure in logs or ReDoS stalls** | Longest-first multi-encoding DLP scrubbing, `hash8` redaction, `time.thread_time()` linear CPU assertions, `gitleaks --redact=100` | `AU-9`, `SI-11`, `SA-11` | [`secret_dlp_registry.py`](security_controls/secret_dlp_registry.py), [`redaction_timing.py`](security_controls/redaction_timing.py), [`.github/scripts/opsec_hygiene_check.py`](.github/scripts/opsec_hygiene_check.py) |
| **Privilege / sandbox escape or mutant policy** | Narrow AppArmor `userns` template (`W^X` scratch, bare-`x` mutant rejected), `--unshare-all`/`--clearenv` `bwrap` auditor | `AC-6`, `CM-7`, `SC-39` | [`containment/apparmor-sandbox.profile`](containment/apparmor-sandbox.profile), [`containment/bwrap_sandbox.py`](containment/bwrap_sandbox.py) (syntax-verified in CI; **not kernel-loaded**) |
| **Skipped tests or forged promotion receipts** | Bind PR/base/integration/tree SHAs, require `executed_steps`, isolate advisory checks, reject duplicate JSON keys | `CM-2`, `CM-3`, `SI-7`, `SR-3` | [`promotion_receipt.py`](ci_provenance/promotion_receipt.py) (offline tests; **receipts currently unsigned** — `POAM-001`) |
| **Key misuse, webhook replay, or backup blind spot** | `AES-256-GCM` + `scrypt` AAD envelopes, `0600` symlink-safe DLQ with HMAC-SHA256 replay checks, GFS freeze on zero good snapshots | `IA-5`, `AU-2`, `AU-9`, `SI-7` | [`vault_crypto.py`](security_controls/vault_crypto.py), [`webhook_dlq.py`](security_controls/webhook_dlq.py), [`backup_alert_policy.py`](security_controls/backup_alert_policy.py) (offline, no KMS/HSM) |
| **Dependency or runtime drift** | Hash-pinned `requirements-ci.txt`, SHA-pinned Actions, `pytest -W error`, `ruff` (`E/F/I/UP/B/SIM/S`), `mypy --strict`, `pip-audit --strict`, Dependabot | `CM-2`, `SA-15`, `SA-22` | [`pyproject.toml`](pyproject.toml), [`requirements-ci.txt`](requirements-ci.txt), [`.github/workflows/ci.yml`](.github/workflows/ci.yml) (no signed SBOM yet — `POAM-004`) |

---

## Documentation & Governance

- [Worked-Example Assurance Case (NIST SP 800-53 Rev 5 & POA&M)](docs/ASSURANCE_CASE_WORKED_EXAMPLE.md)
- [Companion Site: Engineering Portfolio](https://boylenet-labs.github.io/portfolio.html) · [Security Showcase Project Page](https://boylenet-labs.github.io/projects/security-showcase.html)
- [Companion Site: Synthetic RMF ConMon (CA-7) Case Study](https://boylenet-labs.github.io/case-studies/rmf-conmon-assurance/) · [Split-Plane Release Gate Case Study](https://boylenet-labs.github.io/case-studies/release-invariants/)
- [Quick Start](docs/QUICKSTART.md)
- [Hardware Compatibility](docs/HARDWARE_COMPATIBILITY.md)
- [Changelog](CHANGELOG.md) · [Citation](CITATION.cff)
- [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

## License

[MIT](LICENSE)
