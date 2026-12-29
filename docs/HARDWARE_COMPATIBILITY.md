# Hardware & Environment Compatibility Matrix — Boylenet Security Engineering Showcase

Every entry is strictly grounded in `README.md`, `.github/workflows/ci.yml`, and `kernel_rca/xhci-dbc-transfer-ring-stall.md`.

## Verified Environments

| Component / Scope | Exact Verified Environment | Status | Evidence |
| --- | --- | :---: | --- |
| `security_controls/`, `containment/`, `ci_provenance/` | User-space Python `>= 3.12`, hash-pinned `requirements-ci.txt`, GitHub-hosted `ubuntu-latest` CI (offline synthetic fixtures & RFC 5737 addresses) | **VERIFIED** | `.github/workflows/ci.yml`, [`580 passed`](https://github.com/Boylenet-Labs/security-showcase/actions/runs/50845569839) at `b8dcb052` |
| Supply-chain secret scanning | SHA-256-verified `gitleaks v8.30.1` over working tree + full git history (`--redact=100`) | **VERIFIED** | `.github/workflows/ci.yml` |
| `kernel_rca/` bare-metal observation | Intel Arrow Lake PCH xHCI (`0000:80:14.0`), Ubuntu 26.04 `7.0.0-44-generic` / `7.0.0-48-generic` (upstream commit `7ee645963075` inspected through `v7.4-rc6`) | **VERIFIED (reported in Bugzilla #222348)** | `kernel_rca/xhci-dbc-transfer-ring-stall.md` |

## Explicitly Out-of-Scope / Untested Runtime Paths

| Path / Integration | Status | Notes |
| --- | :---: | --- |
| AppArmor profile syntax check (`apparmor_parser -Q -K -S`) | **SYNTAX-VERIFIED ONLY** | Reference template; syntax-verified with `apparmor_parser` in CI (with bare-`x` negative control); not loaded into kernel on hosted CI runners. |
| Live kernel AppArmor loading & `bwrap` user-namespace syscalls | **UNTESTED IN CI** | `containment/tests/test_bwrap_sandbox.py` validates policy/argv invariants in user-space Python and non-loading parser syntax only; see [`ASSURANCE_CASE_WORKED_EXAMPLE.md`](ASSURANCE_CASE_WORKED_EXAMPLE.md) (`POAM-002`). |
| Live GitHub branch-protection APIs, container daemons, Prometheus collectors | **UNTESTED IN CI** | `ci_provenance/` runs offline against synthetic JSON/filesystem fixtures (`checks_service_availability=false`). |
| Live DNS/HTTP egress & external KMS/HSM backends | **UNTESTED IN CI** | Tests use deterministic mocks and `.invalid` / RFC 5737 fixtures. |
| Bare-metal re-test of Mathias Nyman's `v2` fix (`07c25043b233`) | **NOT RE-TESTED HERE** | As noted in `README.md`, [`07c25043b233`](https://github.com/torvalds/linux/commit/07c25043b233834ee0c407f41875161f4fea1bb6) is in mainline (checked 2026-12-29) but not in the `v7.4` tag. |
| Windows / macOS host environments | **UNTESTED** | AppArmor, `bubblewrap`, and `xhci_dbc` RCA target Linux. |

## Related

[Boylenet Labs public repositories](https://github.com/Boylenet-Labs) · [engineering portfolio](https://boylenet-labs.github.io/portfolio.html) · AI-assistance attribution and scope limits: [`README.md`](../README.md)
