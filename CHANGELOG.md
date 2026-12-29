# Changelog

All notable changes to **Boylenet Security Engineering Showcase** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Aligned `pyproject.toml` `[project].version` with the published `v1.0.1` release tag; the tagged `v1.0.1` tree still carries `1.0.0`.
- Updated canonical repository and companion links to the `Boylenet-Labs` organization (PR #8, `ff42c15`).
- Added CI concurrency control, raised job timeouts, and added Dependabot configuration (PR #8, `ff42c15`).
- Bumped `ruff` from `0.17.7` to `0.17.8` (PR #9, `b8dcb05`).
- Test suite: 580 passed on `main` at `b8dcb05` ([ci run 50845569839](https://github.com/Boylenet-Labs/security-showcase/actions/runs/50845569839)).

### Security

- Replaced unkeyed SHA-256 redaction tags with keyed HMAC-SHA256 tags, with a regression test (PR #8, `ff42c15`).

## [1.0.1] - 2026-12-20

Documentation, metadata, and verification polish release. Zenodo DOI: pending (not yet minted).

### Added

- Reproducible quick-start guide (`docs/QUICKSTART.md`), scope-grounded hardware/environment compatibility matrix (`docs/HARDWARE_COMPATIBILITY.md`), verification script (`scripts/verify_benchmarks.py`), and `.github/workflows/benchmark-verify.yml`.
- Repository-local governance and metadata pack: `CITATION.cff`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md`, YAML GitHub issue forms (`.github/ISSUE_TEMPLATE/`), and `.github/PULL_REQUEST_TEMPLATE.md`.
- Cross-links to companion public Boylenet repositories and recent hardening notes in `README.md` (PR #5, `50e61d3`).
- Zenodo archival metadata in `.zenodo.json` (PR #7, `eac0128`).

### Changed

- Aligned `pyproject.toml` `[project].version` from `0.2.0` to `1.0.0` to match the published `v1.0.0` release tag (`a623971`).
- Added MIT license badge and documentation navigation links in `README.md`.

## [1.0.0] - 2026-12-13

### Added

- Initial curated security engineering showcase (`d41bbca`).
- Runtime security controls (`security_controls/`), AppArmor and bubblewrap sandbox containment profiles (`containment/`), CI supply-chain provenance gates (`ci_provenance/`), and Linux kernel `xhci_dbc` root-cause analysis (`kernel_rca/`) (PR #1, `47e7b10`).
- Gitleaks redaction and reviewer-first README polish (PR #2, `4c82179`).
- Hash-pinned reproducible verification environment (`requirements-ci.txt`) and two-minute reviewer navigation path (PR #4, `a623971`).

### Security

- Upgraded GitHub Actions to SHA-pinned Node 24 releases and added SHA256-verified `gitleaks v8.30.1` scanning across both working tree and full git history (PR #3, `dcf979f`).

[Unreleased]: https://github.com/Boylenet-Labs/security-showcase/compare/v1.0.1...HEAD
[1.0.1]: https://github.com/Boylenet-Labs/security-showcase/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/Boylenet-Labs/security-showcase/releases/tag/v1.0.0
