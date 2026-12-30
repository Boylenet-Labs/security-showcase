# Defense-in-Depth Security Architecture

This document explains how the curated modules in `Boylenet-Labs/security-showcase` fit into a layered defense-in-depth topology (depicted with RFC 5737 documentation prefixes).

> **Verification & Scope Boundary:** Network edge appliances (zone firewall, Suricata IDS, DNSSEC/DoT, 802.1X EAP-TLS), live kernel AppArmor loading / `bwrap` enforcement, and private CI merge infrastructure reside **outside** this public repository and are shown as architectural context only. Every module and profile linked in the sections below is shipped in this repository and verified offline via `ruff`, `apparmor_parser -Q -K -S` (syntax only, no kernel load), `pytest`, `opsec_hygiene_check.py`, and `gitleaks`.

---

## Layered Architecture Overview

```mermaid
flowchart TB
    subgraph Edge["Edge Context (Outside Repo — 192.0.2.0/24, RFC 5737 TEST-NET-1)"]
        EDGE_FW["Zone-Based Firewall & Suricata IDS (context)"]
        EDGE_TLS["TLS / mTLS Gateway & DNSSEC / DoT (context)"]
        EDGE_FW --> EDGE_TLS
    end

    subgraph Access["Application & Credential Boundaries (198.51.100.0/24 — RFC 5737 TEST-NET-2)"]
        ROUTE["HTTP Header, CORS, CSP & Cookie Auditor<br/>(security_controls/route_header_audit.py)"]
        APP_SEC["Offline Security Controls<br/>(DLP, Token Lifecycle, AIMD Rate Adapter, URL/SSRF Guard, HMAC DLQ, AES-GCM Vault)"]
        ROUTE --> APP_SEC
    end

    subgraph Containment["Workload Containment & Observability (203.0.113.0/24 — RFC 5737 TEST-NET-3)"]
        AA["AppArmor 4.0 Narrow Userns Profile<br/>(containment/apparmor-sandbox.profile)"]
        BWRAP["Bubblewrap Sandbox Policy Auditor & Builder<br/>(containment/bwrap_sandbox.py)"]
        PROM["Digest Audit & Prometheus AST Guard<br/>(ci_provenance/container_audit.py, prom_namespace_guard.py)"]
        AA --> BWRAP --> PROM
    end

    subgraph Provenance["Public CI & Promotion Verification Gates"]
        RED["Pinned Clean-Env Verification<br/>(ruff, pytest -W error, ReDoS Linear CPU Guard)"]
        RECEIPT["SHA-Bound Promotion Receipts<br/>(ci_provenance/promotion_receipt.py)"]
        OPSEC["OPSEC, Symlink & Gitleaks Hygiene Gates<br/>(.github/scripts/opsec_hygiene_check.py, .github/workflows/ci.yml)"]
        RED --> RECEIPT --> OPSEC
    end

    EDGE_TLS --> Access
    APP_SEC --> Containment
    Containment --> Provenance
```

---

## Shipped Controls vs. External Context

### 1. Edge Context & Route Posture (`192.0.2.0/24` / `198.51.100.0/24`)
- **External network context (not shipped here):** Perimeter firewalling, IDS inspection, 802.1X port auth, and TLS termination operate at the infrastructure layer outside this repository.
- **Verifiable in this repo:** [`route_header_audit.py`](security_controls/route_header_audit.py) inspects route header specs and statically parses Flask `after_request` AST hooks for required defensive headers (`CSP`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`), wildcard/credential CORS leaks, and `HttpOnly`/`Secure`/`SameSite`/`__Host-` cookie flags, failing closed with score `0` on unparseable inputs.

### 2. Credential, Egress & ReDoS Boundaries (`198.51.100.0/24`)
- **At-rest envelope crypto:** [`vault_crypto.py`](security_controls/vault_crypto.py) implements `AES-256-GCM` envelopes with `scrypt` KDF, 96-bit CSPRNG nonces, schema+key AAD binding, `hmac.compare_digest` passphrase checks, and `0600` symlink-refusing atomic I/O (tested offline without an external KMS/HSM).
- **SSRF & URL credential redaction:** [`url_secret_boundary.py`](security_controls/url_secret_boundary.py) masks `userinfo@` and sensitive query parameters across raw, JSON-escaped, and multi-layer percent-encoded URLs, and validates outbound HTTP(S) targets against obfuscated IPv4 literals, IPv6-embedded IPv4 tunnels, and mocked multi-answer DNS-rebinding fixtures.
- **Linear-time DLP & ReDoS immunity:** [`secret_dlp_registry.py`](security_controls/secret_dlp_registry.py) and [`redaction_timing.py`](security_controls/redaction_timing.py) enforce `O(N)` CPU scaling using `time.thread_time()` and equal-batch assertions, paired with positive controls for quadratic/backtracking scanners.
- **Resilient telemetry & queuing:** [`token_lifecycle.py`](security_controls/token_lifecycle.py), [`rate_adapter.py`](security_controls/rate_adapter.py), [`webhook_dlq.py`](security_controls/webhook_dlq.py), and [`backup_alert_policy.py`](security_controls/backup_alert_policy.py) handle unverified JWT expiry telemetry (never auth), bounded per-domain `Retry-After` / AIMD pacing, digest-only HMAC-signed webhook DLQ replay, and credential-free GFS backup policy evaluation.

### 3. Workload Containment & Observability Integrity (`203.0.113.0/24`)
- **Host/sandbox policy (`containment/`):** [`apparmor-sandbox.profile`](containment/apparmor-sandbox.profile) is a reference template; syntax-verified with `apparmor_parser` in CI; not loaded into kernel on hosted CI runners. It targets hosts keeping `kernel.apparmor_restrict_unprivileged_userns=1` enabled (with non-executable `rwkl` scratch dirs). [`bwrap_sandbox.py`](containment/bwrap_sandbox.py) validates profile invariants (including rejecting bare `x` on allow rules) and hardened `--unshare-all` / `--clearenv` / `--ro-bind` command lines offline (tests do not invoke live `bwrap` syscalls).
- **Container & metric provenance (`ci_provenance/`):** [`container_audit.py`](ci_provenance/container_audit.py) validates SHA-256 image pins and `OOMKilled`/restart signals from supplied offline JSON fixtures while recording `checks_service_availability=false`; [`prom_namespace_guard.py`](ci_provenance/prom_namespace_guard.py) statically evaluates Python ASTs and shell scripts and parses `*.prom` collector directories against Prometheus 0.0.4 exposition rules.

### 4. CI Supply-Chain Provenance & Public Verification
- **SHA-bound promotion evidence:** [`promotion_receipt.py`](ci_provenance/promotion_receipt.py) verifies offline JSON receipts binding `pr_head_sha`, `base_sha`, `integration_sha`, workflow run/attempt, and `tested_tree_sha`, separating `executed_steps` from `skipped_steps` and isolating advisory checks (such as `CodeRabbit`) from first-party required checks.
- **Public repository CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)):** Installs pinned hash-verified dependencies from [`requirements-ci.txt`](requirements-ci.txt) on `ubuntu-latest` (Python 3.12), then runs `ruff check .`, `pytest -q` (with `filterwarnings = ["error"]`), [`.github/scripts/opsec_hygiene_check.py`](.github/scripts/opsec_hygiene_check.py), and SHA-256-verified `gitleaks` (`--redact=100`) scans on both the working tree and git history. Verified `main` baseline: release `v1.0.1`, [`592 passed`](https://github.com/Boylenet-Labs/security-showcase/actions/runs/52633587233) on `main` commit `17b94ed040`.

---

## Related Links & Authorship

- [Boylenet Labs public repositories](https://github.com/Boylenet-Labs) · [engineering portfolio](https://boylenet-labs.github.io/portfolio.html) · [project page](https://boylenet-labs.github.io/projects/security-showcase.html) · [worked-example assurance case](docs/ASSURANCE_CASE_WORKED_EXAMPLE.md) · [RMF ConMon case study](https://boylenet-labs.github.io/case-studies/rmf-conmon-assurance/)
- Adjacent work: [`usbc-net`](https://github.com/Boylenet-Labs/usbc-net) (builds on the USB debug path studied in `kernel_rca/`) · [`bench`](https://github.com/Boylenet-Labs/bench) (benchmark receipt validation)
- Matthew Boyle directs the work, reviews it and is responsible for the results. AI tools assist with implementation, testing and documentation.
