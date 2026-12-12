# Defense-in-Depth Security Architecture

This document outlines the layered security model implemented across the curated modules in this showcase: segmented network zones (depicted using RFC 5737 documentation prefixes), host/workload containment, cryptographic & application boundaries, and fail-closed CI supply-chain provenance gates.

---

## Layered Architecture Overview

```mermaid
flowchart TB
    subgraph Edge["Edge Ingress & DNS / TLS (`192.0.2.0/24` - RFC 5737 TEST-NET-1)"]
        EDGE_FW["Zone-Based Firewall & Suricata IDS"]
        EDGE_TLS["TLS 1.3 + Client mTLS Gateway & DNSSEC / DoT"]
        EDGE_FW --> EDGE_TLS
    end

    subgraph Access["Identity & East-West Access (`198.51.100.0/24` - RFC 5737 TEST-NET-2)"]
        EAP["802.1X EAP-TLS Network Access Control"]
        APP_SEC["Application Security Controls<br/>(DLP, Token Lifecycle, AIMD Rate Adapter, URL/SSRF Guard, HMAC DLQ, AES-GCM Vault)"]
        EAP --> APP_SEC
    end

    subgraph Containment["Host & Workload Containment (`203.0.113.0/24` - RFC 5737 TEST-NET-3)"]
        AA["AppArmor 4.0 Narrow Userns Profile<br/>(userns restricted host-wide; bwrap confined)"]
        BWRAP["Bubblewrap Sandbox Policy<br/>(--unshare-all, --die-with-parent, --ro-bind, /etc/shadow & .ssh denied)"]
        PROM["Observability & Audit<br/>(SHA-256 Digest Audit, AST Metric Namespace Guard)"]
        AA --> BWRAP
    end

    subgraph Provenance["Cross-Family CI & Supply-Chain Provenance"]
        RED["RED -> GREEN Verification<br/>(ruff, pytest -W error, ReDoS Linear CPU Guard)"]
        REVIEW["Cross-Family Adversarial Review Gate"]
        RECEIPT["SHA-Bound Promotion Receipts<br/>(commit + git tree + step execution evidence)"]
        OPSEC["OPSEC, Symlink & Gitleaks Hygiene Gates"]
        RED --> REVIEW --> RECEIPT --> OPSEC
    end

    EDGE_TLS --> Access
    APP_SEC --> Containment
    Containment --> Provenance
```

---

## Zone & Control Boundaries

### 1. Edge Ingress, IDS, and Transport Security (`192.0.2.0/24`)
- **Zone-Based Firewall + Suricata IDS:** Separates untrusted ingress, workload compute, and out-of-band management planes with default-deny inter-zone rules and signature/anomaly inspection on east-west transitions.
- **TLS & Route Posture:** Enforces TLS `>=1.2`/`1.3`, strict SNI, mTLS on administrative endpoints, and automated verification of HTTP defensive headers (`CSP`, `HSTS`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, CORS origin/credentials isolation, and `__Host-` / `HttpOnly` / `Secure` / `SameSite` cookie flags) via [`route_header_audit.py`](security_controls/route_header_audit.py).

### 2. Identity, Egress Controls & Secret Hygiene (`198.51.100.0/24`)
- **802.1X EAP-TLS & Least-Privilege Credentials:** Certificate-authenticated port access paired with at-rest AES-256-GCM credential envelopes (`scrypt` KDF, 96-bit CSPRNG nonces, schema+key AAD binding, `0600` symlink-refusing atomic I/O) in [`vault_crypto.py`](security_controls/vault_crypto.py).
- **SSRF & URL Credential Boundaries:** [`url_secret_boundary.py`](security_controls/url_secret_boundary.py) blocks non-HTTP(S) schemes, userinfo smuggling, obfuscated IPv4 literals (octal/hex/dword), IPv6-embedded IPv4 tunnels (mapped/6to4/Teredo/NAT64), and mixed DNS-rebinding answers while pinning vetted IPs.
- **Linear-Time DLP & ReDoS Immunity:** [`secret_dlp_registry.py`](security_controls/secret_dlp_registry.py), [`url_secret_boundary.py`](security_controls/url_secret_boundary.py), and [`redaction_timing.py`](security_controls/redaction_timing.py) enforce `O(N)` CPU scaling under hostile repetition so log/artifact scrubbing cannot become a CPU denial-of-service vector.

### 3. Workload Containment & Observability Integrity (`203.0.113.0/24`)
- **Kernel & Sandbox Isolation:** Keeps `kernel.apparmor_restrict_unprivileged_userns=1` enforced host-wide while confining `/usr/bin/bwrap` under [`apparmor-sandbox.profile`](containment/apparmor-sandbox.profile) and validating namespace/mount/credential-denial invariants through [`bwrap_sandbox.py`](containment/bwrap_sandbox.py).
- **Container & Metric Provenance:** [`container_audit.py`](ci_provenance/container_audit.py) enforces immutable `sha256` image digest pins and publishes `0644` atomic Prometheus textfiles with explicit scope metadata, while [`prom_namespace_guard.py`](ci_provenance/prom_namespace_guard.py) statically evaluates Python ASTs and shell emitters so metric collisions cannot break scraping.

### 4. Cross-Family CI & Supply-Chain Provenance
- **Verification Discipline:** Changes follow a RED-first workflow backed by unit tests, warnings-as-errors `pytest`, `ruff` linting, and CPU scaling invariants, followed by independent cross-family adversarial review.
- **Fail-Closed Promotion:** [`promotion_receipt.py`](ci_provenance/promotion_receipt.py) binds each promotion decision to `pr_head_sha`, `base_sha`, `integration_sha`, Actions `workflow_run_id`/`run_attempt`, `tested_commit_sha`/`tested_tree_sha`, and step-level `executed_steps` evidence, paired with continuous OPSEC and `gitleaks` gates in [`.github/workflows/ci.yml`](.github/workflows/ci.yml).
