# Quick Start — Boylenet Security Engineering Showcase

Hash-pinned, zero-hardware reproducible verification for Python `>= 3.12`.

## Prerequisites

- Python `>= 3.12`.
- Optional: `gitleaks` (`v8.30.1`, SHA-256 pinned in `.github/workflows/ci.yml`) for local secret scanning.

## 1. Clone & Install Hash-Pinned Verification Environment

```bash
git clone https://github.com/mcboyle/boylenet-security-showcase.git
cd boylenet-security-showcase
python3 -m venv .venv
.venv/bin/python -m pip install --disable-pip-version-check --require-hashes -r requirements-ci.txt
```

## 2. Run Full Verification Gates

```bash
.venv/bin/ruff check .
.venv/bin/pytest -q
.venv/bin/python .github/scripts/opsec_hygiene_check.py
.venv/bin/python scripts/verify_benchmarks.py --self-test
.venv/bin/python scripts/verify_benchmarks.py
```

## 3. Targeted Module Checks

```bash
# Runtime DLP & ReDoS CPU-scaling guards
.venv/bin/pytest -q security_controls/tests/test_secret_dlp_registry.py security_controls/tests/test_redaction_timing.py

# AppArmor & bubblewrap policy auditor
.venv/bin/pytest -q containment/tests/test_bwrap_sandbox.py

# SHA-bound CI promotion receipts
.venv/bin/pytest -q ci_provenance/tests/test_promotion_receipt.py
```

## 4. Refreshing Pinned Dependencies

```bash
uv pip compile --upgrade pyproject.toml --extra dev --universal --generate-hashes -o requirements-ci.txt
```

See [`docs/HARDWARE_COMPATIBILITY.md`](HARDWARE_COMPATIBILITY.md) for verification scope boundaries (`kernel_rca/` vs offline Python controls).
