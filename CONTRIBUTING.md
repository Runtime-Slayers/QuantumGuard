# Contributing to QuantumGuard (`quantumguard-cnsa2`)

Thank you for helping strengthen **Runtime-Slayers/QuantumGuard**. Please follow [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) and [GOVERNANCE.md](GOVERNANCE.md).

## Finding Small Tasks

New contributors are encouraged to start with issues labeled **`good first issue`** or **`help wanted`** (e.g., new CBOM language rules, documentation clarity, additional Wycheproof/ACVP test fixtures, or `demo_server` edge-case tests).

## Contribution Process

1. **Branch from `main`** — fork the repository (or create a feature branch off `main` if you have push access). `main` is branch-protected; direct pushes are disabled.
2. **Sign off every commit (DCO 1.1)** — use `git commit -s` to add a `Signed-off-by:` trailer certifying the submission under the MIT License.
3. **Make atomic commits** — keep each pull request focused on a single logical change with clear commit messages and tests.
4. **Open a Pull Request against `main`** — describe the change, any cryptographic/protocol impact, and how you verified it.
5. **Two-Person Review** — substantive PRs require review from at least one independent reviewer (two maintainers for `crypto_core.py`, `guard.py`, `tunnel.py`, and `formal/*.spthy`).
6. **Wait for all required CI checks to pass**:
   - Pytest, Bandit, Live Fuzz & CBOM Gate (Python 3.13, `>= 90%` coverage)
   - Analyze (Python) CodeQL SAST
   - Automated CycloneDX CBOM Audit (NSA CNSA 2.0 / EO 14412 / India CII)
   - Tamarin Prover Symbolic Verification (Ubuntu 24.04)
   - Property-Based Fuzz Smoke (Hypothesis + Wire Parser)

## Requirements for Acceptable Contributions

- **Runtime & Cryptography:** Python `3.13+` with `cryptography>=50.0.0` (OpenSSL `4.0+`).
- **Per-File SPDX Header:** Every new `.py` file in `quantumguard/` or `demo_server/` must begin with:
  ```python
  # SPDX-License-Identifier: MIT
  # Copyright (c) 2026 Runtime-Slayers Contributors
  ```
- **Linting (0 errors):**
  ```bash
  ruff check quantumguard demo_server --select S,B,E,F --ignore E501
  ```
- **Testing & Coverage (all passing, `>= 90%` statement / `>= 80%` branch):**
  ```bash
  pytest -q --cov=quantumguard --cov-branch --cov-fail-under=90
  ```
  New features and bug fixes MUST include automated unit/regression tests.
- **Strict NSA CNSA 2.0 Compliance:** Do not introduce legacy RSA, ECDSA, X25519-only, or sub-CNSA `ML-KEM-512` primitives (enforced automatically by `quantumguard-cbom`).
- **Supply-Chain Pinning:** Pin any new GitHub Actions by full commit SHA and any Docker base images by immutable `@sha256:` digest.
- **Security Disclosures:** Never report security vulnerabilities in public issues or pull requests. Use the private disclosure process in [SECURITY.md](SECURITY.md).
- **Licensing:** By submitting a contribution, you agree that it will be licensed under the repository's [LICENSE](LICENSE) (MIT License).
