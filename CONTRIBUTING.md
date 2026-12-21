# Contributing to QuantumGuard (`quantumguard-cnsa2`)

Thank you for helping strengthen **Runtime-Slayers/QuantumGuard**.

## Contribution Process

1. **Branch from `main`** — fork the repository (or create a feature branch off `main` if you have push access). `main` is branch-protected; direct pushes are disabled.
2. **Make atomic commits** — keep each pull request focused on a single logical change with clear commit messages.
3. **Open a Pull Request against `main`** — describe the change, any cryptographic/protocol impact, and how you tested it.
4. **Wait for all required CI checks to pass**:
   - Pytest, Bandit, Live Fuzz & CBOM Gate (Python 3.13)
   - Analyze (Python) CodeQL SAST
   - Automated CycloneDX CBOM Audit (NSA CNSA 2.0 / EO 14412 / India CII)
   - Tamarin Prover Symbolic Verification (Ubuntu 24.04)
   - Property-Based Fuzz Smoke (Hypothesis + Wire Parser)

## Requirements for Acceptable Contributions

- **Runtime & Cryptography:** Python `3.13+` with `cryptography>=50.0.0` (OpenSSL `4.0+`).
- **Linting (0 errors):**
  ```bash
  ruff check quantumguard demo_server --select S,B,E,F --ignore E501
  ```
- **Testing (all passing):**
  ```bash
  pytest -q
  ```
  Add unit or regression tests for any new cryptographic, wire-protocol, firewall, CBOM, or `demo_server` behavior.
- **Strict NSA CNSA 2.0 Compliance:** Do not introduce legacy RSA, ECDSA, X25519-only, or sub-CNSA `ML-KEM-512` primitives (enforced automatically by `quantumguard-cbom`).
- **Supply-Chain Pinning:** Pin any new GitHub Actions by full commit SHA and any Docker base images by immutable `@sha256:` digest.
- **Security Disclosures:** Never report security vulnerabilities in public issues or pull requests. Use the private disclosure process in [SECURITY.md](SECURITY.md).
- **Licensing:** By submitting a contribution, you agree that it will be licensed under the repository's [LICENSE](LICENSE) (MIT License).
