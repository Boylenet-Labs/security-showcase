# Worked-Example Assurance Case — Boylenet Security Engineering Showcase

> **Disclaimer:** **Worked example for a public reference toolkit — NOT an accredited system or employer work product.** This document illustrates how ISSO / Risk Management Framework (RMF) artifacts map onto an open-source software toolkit. It does not represent an Authority to Operate (ATO), a production System Security Plan (SSP), or any employer/agency system.

---

## 1. System Boundary & Authorization Scope

This worked example scopes the public [`Boylenet-Labs/security-showcase`](https://github.com/Boylenet-Labs/security-showcase) toolkit (`pyproject.toml` `1.0.1`, Python `>= 3.12`) and its GitHub-hosted CI verification pipeline.

```mermaid
flowchart LR
    DEV["Contributor PR / Push<br/>(Untrusted Input)"] --> CI["GitHub-Hosted CI<br/>ubuntu-latest · contents: read"]
    subgraph Boundary["In-Scope Reference Toolkit Boundary"]
        CI --> LINT["ruff check ."]
        CI --> AA["apparmor_parser -Q -K -S<br/>(syntax only, no kernel load)"]
        CI --> TEST["pytest -q<br/>(synthetic fixtures only)"]
        CI --> OPSEC["opsec_hygiene_check.py<br/>+ gitleaks --redact=100"]
        TEST --> MODS["security_controls/ · containment/<br/>ci_provenance/"]
    end
    MODS -.->|"Out of scope"| EXT["Live Kernel / bwrap Runtime<br/>External KMS · Branch Protection<br/>Cryptographic Artifact Signing"]
```

| Layer | In Scope (Verifiable in This Repo) | Out of Scope (Not Implemented or Tested Here) |
| --- | --- | --- |
| **Application & Runtime Controls** | Offline libraries in `security_controls/` (header/CSP/CORS/cookie auditor, URL/SSRF boundary, AES-256-GCM vault envelope, literal DLP scrubber, ReDoS linear CPU guard, JWT expiry telemetry, AIMD rate adapter, digest-only webhook DLQ, backup alert/GFS policy) | Live web servers, real DNS/HTTP egress, external KMS/HSM key custody, production secret rotation |
| **Workload Containment** | Reference AppArmor 4.0 template (`containment/apparmor-sandbox.profile`, syntax-verified with `apparmor_parser -Q -K -S`) and offline `bwrap` argv/policy auditor (`containment/bwrap_sandbox.py`) | Loading AppArmor into a live kernel, running `bwrap` user-namespace syscalls, runtime confinement verification |
| **CI Provenance & Hygiene** | Offline SHA-bound promotion receipts (`ci_provenance/promotion_receipt.py`), container digest audit (`ci_provenance/container_audit.py`), Prometheus 0.0.4 AST/exposition guard (`ci_provenance/prom_namespace_guard.py`), hash-pinned `requirements-ci.txt`, SHA-pinned GitHub Actions, `opsec_hygiene_check.py`, `gitleaks --redact=100` | Cryptographic receipt signing / SLSA / Sigstore attestations, live GitHub branch-protection APIs, live container daemons, live Prometheus scrapers |
| **Kernel Investigation** | Documentation of upstream `xhci_dbc` RCA (`kernel_rca/xhci-dbc-transfer-ring-stall.md`) referencing public Bugzilla `#222348` and commit `07c25043b233` | Automated bare-metal regression testing of `07c25043b233` |

---

## 2. Threat Model

### Assets
- **Repository & pipeline integrity:** Source code, CI workflows, dependency locks, and verification receipts.
- **Sensitive data hygiene:** Zero leakage of credentials, private keys, non-public host identifiers, or non-documentation IP addresses.
- **Synthetic security primitives:** Reference vault ciphertexts, webhook replay envelopes, and sandbox command specs processed by callers.

### Threat Actors & Trust Boundaries
- **Untrusted PR / malformed input:** Attempts to introduce broken policy rules (e.g., bare `x` in AppArmor allow rules), path traversal, symlink escapes, duplicate JSON keys, `NaN`/`Infinity`, or ReDoS payloads.
- **Compromised dependency or third-party check:** Attempts to tamper with Python packages, GitHub Actions, or advisory check results to bypass first-party verification.
- **Misconfigured host / operator error:** Relaxes `kernel.apparmor_restrict_unprivileged_userns` to `0`, mounts `/`, logs raw credentials, or skips test steps in a green CI job.

### Threats, Mitigations & Explicit Residual Risk

| Threat | Primary Mitigation in Repo | Explicit Residual Risk |
| --- | --- | --- |
| **Forged or replayed promotion receipt** | `ci_provenance/promotion_receipt.py` binds PR/base/integration/tree SHAs, separates `executed_steps` from `skipped_steps`, rejects duplicate JSON keys & non-finite numbers, and isolates advisory checks | **High (Open Gap — POAM-001):** Receipts are **unsigned**. There is no SLSA provenance attestation or Sigstore signature verification today; callers must trust the receipt transport. |
| **Broken or non-enforcing AppArmor sandbox policy** | `containment/apparmor-sandbox.profile` uses non-executable `rwkl` scratch dirs (`W^X`), `audit_apparmor_profile()` rejects bare `x` and `sysctl=0` mutants, and CI runs `apparmor_parser -Q -K -S` | **High (Open Gap — POAM-002):** Profile is **not loaded into a kernel** or tested with a live `bwrap` binary in CI. `deny capability sys_admin` and omitted `mount`/exec rules may prevent live `bwrap` execution until tuned and tested on a disposable VM. |
| **Sandbox escape via mount/symlink/env smuggling** | `containment/bwrap_sandbox.py` enforces `--unshare-all`, `--die-with-parent`, `--new-session`, `--clearenv`, explicit `--ro-bind`, symlink ancestor checks, and sensitive-path deny-lists | **Medium (Open Gap — POAM-003):** Validated statically in Python only; dynamic kernel/TOCTOU escape testing has not been performed. |
| **Supply-chain tampering in CI** | Hash-verified `requirements-ci.txt` (`--require-hashes`), SHA-pinned Actions, hash-pinned PyYAML wheel in `benchmark-verify.yml`, SHA-256-verified `gitleaks v8.30.1`, Dependabot updates | **Medium (Open Gap — POAM-004):** CI runs `pip-audit --strict` on `requirements-ci.txt`, but no generated/signed CycloneDX or SPDX SBOM is published; GitHub-hosted runners remain a shared trust dependency. |
| **Secret leakage & ReDoS on diagnostic paths** | `secret_dlp_registry.py`, `url_secret_boundary.py`, `route_header_audit.py` (`hash8:` HMAC-SHA256 tags), `redaction_timing.py` (`assert_linear_cpu`), `opsec_hygiene_check.py`, `gitleaks --redact=100` | **Low–Medium:** CPython GC and string immutability prevent deterministic memory zeroization; offline tests cannot observe live log sinks. |

---

## 3. NIST SP 800-53 Rev 5 Control Mapping (16 Controls)

Status labels distinguish **Implemented (synthetic tests)** from **Partial** (syntax/static checks exist, live runtime or cryptographic layer is absent) and **Planned / Gap** (tracked in Section 4 POA&M).

| Control ID & Title | Status | Public Repository Evidence | Key Gap / Scope Note |
| --- | --- | --- | --- |
| **AC-6** — Least Privilege | **Partial** | `containment/apparmor-sandbox.profile`, `containment/bwrap_sandbox.py`, `containment/tests/test_bwrap_sandbox.py`, `.github/workflows/ci.yml` (`permissions: contents: read`) | CI token privilege is read-only; AppArmor profile is syntax-verified only and not kernel-enforced (POAM-002). |
| **AU-2** — Event Logging | **Implemented (synthetic tests)** | `ci_provenance/promotion_receipt.py` (`BD_CI_PROVENANCE`, `executed_steps` vs `skipped_steps`), `security_controls/webhook_dlq.py`, `security_controls/token_lifecycle.py` | No central SIEM collector or live log-retention pipeline in this repo. |
| **AU-9** — Protection of Audit Information | **Implemented (synthetic tests)** | `security_controls/webhook_dlq.py` (`0o600`, `os.O_NOFOLLOW`, `flock`, atomic `fsync` + `os.replace`, digest-only ledger), `security_controls/route_header_audit.py` (`hash8:` redaction), `.github/workflows/ci.yml` (`gitleaks --redact=100`) | Local file locking and redaction only; no WORM/immutable remote audit archive. |
| **CM-2** — Baseline Configuration | **Implemented (offline/CI)** | `pyproject.toml`, `requirements-ci.txt` (`--require-hashes`), `.github/workflows/ci.yml`, `.github/workflows/benchmark-verify.yml`, `ci_provenance/container_audit.py` | Signed SBOM generation and verification are not yet automated (POAM-004). |
| **CM-3** — Configuration Change Control | **Partial** | `ci_provenance/promotion_receipt.py` (SHA/tree binding, required `executed_steps`, isolated advisory checks), `.github/workflows/ci.yml` (PR/push gates) | Receipts are unsigned (`POAM-001`) and live GitHub branch-protection APIs are outside repo scope. |
| **CM-7** — Least Functionality | **Partial** | `containment/bwrap_sandbox.py` (`--unshare-all`, `--unshare-net` default, `--clearenv`, no `/` bind), `containment/apparmor-sandbox.profile` (`W^X` `rwkl` scratch dirs, `deny capability`, `deny network raw`), `security_controls/url_secret_boundary.py` | Live `bwrap`/kernel enforcement and egress firewalling are untested in CI (POAM-002, POAM-003). |
| **IA-5** — Authenticator Management | **Implemented (synthetic tests)** | `security_controls/vault_crypto.py` (`scrypt`, `AES-256-GCM` AAD, `hmac.compare_digest`, `0600` atomic I/O), `security_controls/secret_dlp_registry.py`, `security_controls/token_lifecycle.py` (telemetry only, never auth), `.github/scripts/opsec_hygiene_check.py` | No external KMS/HSM integration, automated key rotation, or escrow. |
| **SA-11** — Developer Testing and Evaluation | **Implemented (unit & negative controls)** | `.github/workflows/ci.yml`, `.github/workflows/benchmark-verify.yml`, `security_controls/redaction_timing.py` (`assert_linear_cpu`), `containment/tests/test_bwrap_sandbox.py` (bare-`x` mutant + `apparmor_parser`), `scripts/verify_benchmarks.py --self-test` | Dynamic sandbox escape testing against a live kernel is absent (POAM-003). |
| **SA-15** — Development Process, Standards, and Tools | **Implemented (CI/packaging)** | `pyproject.toml` (`filterwarnings = ["error"]`, `ruff` rules `E/F/I/UP/B/SIM/S`), `.github/workflows/ci.yml` (`mypy --strict`, `pip-audit --strict`), `.github/scripts/opsec_hygiene_check.py` | `ci_provenance` strict typing is a follow-up; branch-protection enforcement and external code-review policy reside outside this repo. |
| **SA-22** — Unsupported System Components | **Partial** | `pyproject.toml` (`requires-python = ">=3.12"`, bounded dependencies), `requirements-ci.txt` (`--require-hashes`), `.github/workflows/ci.yml` (`pip-audit --strict`), `.github/dependabot.yml` | No signed SBOM published yet (`POAM-004`). |
| **SC-7** — Boundary Protection | **Partial** | `security_controls/url_secret_boundary.py` (canonicalization, obfuscated/private literal rejection, mocked DNS-rebinding pinning), `security_controls/route_header_audit.py` | Offline unit tests with mocked DNS only; no live egress firewall or perimeter IDS in this repo. |
| **SC-39** — Process Isolation | **Partial** | `containment/bwrap_sandbox.py` (`--unshare-all`, `--die-with-parent`, `--new-session`, isolated `--proc`/`--dev`/`--tmpfs`), `containment/apparmor-sandbox.profile` (narrow `/usr/bin/bwrap` `userns` template) | Namespace isolation is verified on argv/profile text only, not in live kernel runtime (POAM-002, POAM-003). |
| **SI-7** — Software, Firmware, and Information Integrity | **Partial** | `ci_provenance/promotion_receipt.py` (SHA/tree binding, strict JSON), `ci_provenance/prom_namespace_guard.py` (strict Prometheus 0.0.4 parser), `security_controls/vault_crypto.py` (AEAD tag), `security_controls/webhook_dlq.py` (HMAC-SHA256), `requirements-ci.txt` (`--require-hashes`) | Cryptographic signing of promotion receipts and SLSA provenance verification are absent (POAM-001). |
| **SI-10** — Information Input Validation | **Implemented (synthetic tests)** | `security_controls/url_secret_boundary.py` (strict URL parsing), `ci_provenance/promotion_receipt.py` (duplicate JSON key & non-finite rejection), `ci_provenance/prom_namespace_guard.py` (strict Prometheus 0.0.4 parser), `security_controls/token_lifecycle.py` (8192 B cap, canonical Base64url) | Covers library/CLI inputs offline; live service request parsing is out of scope. |
| **SI-11** — Error Handling | **Implemented (synthetic tests)** | `security_controls/secret_dlp_registry.py` (longest-first multi-encoding DLP scrubber), `security_controls/url_secret_boundary.py` (credential masking), `security_controls/route_header_audit.py` (`hash8:` redaction, score `0` on parse error), `.github/scripts/opsec_hygiene_check.py` | CPython string immutability limits deterministic memory zeroization; live log sinks are out of scope. |
| **SR-3** — Supply Chain Controls and Processes | **Partial** | `requirements-ci.txt`, full-SHA-pinned Actions in `.github/workflows/ci.yml` and `benchmark-verify.yml`, `pip-audit --strict`, hash-pinned PyYAML wheel, `.github/dependabot.yml`, `ci_provenance/container_audit.py`, `ci_provenance/promotion_receipt.py` (advisory check isolation) | Signed SBOM and SLSA build attestations are absent (POAM-001, POAM-004). |

---

## 4. Sample Plan of Action & Milestones (POA&M)

> Milestone dates below are **illustrative** worked-example targets, not committed SLA dates.

| POA&M ID | Weakness / Real Public Gap | Related Controls | Severity | Owner (Illustrative) | Target Date (Illustrative) | Planned Remediation & Exit Evidence | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **POAM-001** | Promotion receipts in `ci_provenance/promotion_receipt.py` are unsigned; no SLSA provenance or Sigstore attestation exists | `SI-7`, `SR-3`, `AU-9` | **High** | Repository maintainer | 2027-03-31 | Emit signed in-toto / SLSA build provenance (e.g., Sigstore keyless or hardware-backed key) in CI and add offline signature verification with tampered-payload negative controls | Open |
| **POAM-002** | `containment/apparmor-sandbox.profile` is syntax-checked only (`apparmor_parser -Q -K -S`) and never kernel-loaded or tested with `bwrap` | `AC-6`, `CM-7`, `SC-39`, `SA-11` | **High** | Repository maintainer | 2027-04-30 | Run a disposable Linux VM job that loads the profile, reconciles required `capability`/`mount`/exec rules for `bwrap`, executes a sandboxed command, and proves reads of `~/.ssh` and `/etc/shadow` are denied | Open |
| **POAM-003** | No dynamic sandbox escape or TOCTOU race testing validates `bwrap_sandbox.py` under a live kernel | `SA-11`, `SC-39`, `CM-7` | **Medium** | Repository maintainer | 2027-05-31 | Add an opt-in VM harness testing symlink swaps, mount-propagation escapes, `/proc` exposure, and blocked egress under `--unshare-net` | Open |
| **POAM-004** | No CycloneDX/SPDX SBOM generation or SBOM signature is published on releases (`pip-audit --strict` now runs in CI) | `CM-2`, `SR-3`, `SI-7` | **Medium** | Repository maintainer | 2027-06-30 | Generate and attest an SBOM from `requirements-ci.txt` in CI and archive SHA-256 checksums alongside releases | Open |

**Illustrative Risk-Acceptance Pattern (Not Used Here):** Any deferred item in a real SSP would record an explicit authorizing owner, business justification, compensating controls (e.g., offline-only reference scope, hash-pinned lockfile, read-only CI token), and a mandatory review/expiry date (maximum 90 days for High, 180 days for Medium).

---

## 5. Continuous Monitoring & Evidence Refresh

| Check | Trigger / Cadence | Workflow / Tool | Pass Artifact / Signal |
| --- | --- | --- | --- |
| Lint, AppArmor syntax + negative control, pytest (`-W error`), OPSEC, `gitleaks` | Every push & PR targeting `main` | [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) | Green `ci` check on `ubuntu-latest` |
| Metadata, binary units, YAML, OPSEC self-test | Every push & PR targeting `main` | [`.github/workflows/benchmark-verify.yml`](../.github/workflows/benchmark-verify.yml) | Green `verify-benchmarks` check |
| Dependency update PRs | Automated schedule | [`.github/dependabot.yml`](../.github/dependabot.yml) | Dependabot PRs gated by `ci.yml` |
| Local reviewer reproduction | On demand | `scripts/verify_benchmarks.py` + `pytest -q` | Zero errors, zero findings |

---

## 6. Reproduce Locally (No Special Hardware Required)

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --disable-pip-version-check --require-hashes -r requirements-ci.txt
.venv/bin/ruff check .
.venv/bin/pytest -q
apparmor_parser -Q -K -S containment/apparmor-sandbox.profile > /dev/null
.venv/bin/python .github/scripts/opsec_hygiene_check.py
.venv/bin/python scripts/verify_benchmarks.py --self-test
.venv/bin/python scripts/verify_benchmarks.py
```

## Related

- [`README.md`](../README.md) · [`ARCHITECTURE.md`](../ARCHITECTURE.md) · [`docs/HARDWARE_COMPATIBILITY.md`](HARDWARE_COMPATIBILITY.md) · [`SECURITY.md`](../SECURITY.md)
- Companion site: [Engineering Portfolio](https://boylenet-labs.github.io/portfolio.html) · [Synthetic RMF ConMon (CA-7) Case Study](https://boylenet-labs.github.io/case-studies/rmf-conmon-assurance/) · [Split-Plane Release Gate Case Study](https://boylenet-labs.github.io/case-studies/release-invariants/) *(note: this repository's CI emits standard `0/1` exit codes; the companion `CA-7` design illustrates the `0/1/3/4` compliant/failure/inconclusive/integrity contract).*
