# QuantumGuard Formal Symbolic Verification (Tamarin Prover)

`quantumguard_handshake.spthy` models the QuantumGuard `v0.2.0` 3-message + commit-barrier protocol under a Dolev-Yao network adversary augmented with a classical CRQC oracle (`Reveal_Classical_ECDH_Client` / `Reveal_Classical_ECDH_Server`).

## Modeled Protocol & Security Properties

- **Key Schedule**:
  `K_c2s / K_s2c / K_mac = HKDF-SHA384(K_QKD || K_MLKEM1024 || K_P384, <H(CH || SH), suite_cnsa2, qkd_key_id>)`
- **Mutual Authentication**: `ML-DSA-87` signatures bind full handshake transcripts (`ClientHello` & `ClientHello || ServerHello`), ephemeral hybrid shares, nonces, and single-use linear ETSI GS QKD 014 `qkd_key_id` tokens.
- **Asymmetric-Abort Commit Barrier**: `Client_Transmit_AppData` strictly requires the `Client_Session_Ready` linear state, which can only be produced after `Client_Recv_CommitAck` verifies the server's `SERVER_COMMIT_ACK` Wegman-Carter/HMAC commitment tag.

### Formal Lemmas

1. `executable` — Sanity trace witness proving an honest handshake completes end-to-end.
2. `session_key_secrecy` — Adversary cannot derive `k_c2s` or `k_s2c` **even if ephemeral classical ECDH P-384 scalars are leaked** (`ClassicalECCompromised`), assuming honest long-term `ML-DSA-87` identity keys and uncompromised QKD/`ML-KEM-1024`.
3. `mutual_authentication` — Injective agreement between Client and Server on `(transcript, qkd_key_id, k_c2s, k_s2c)`, ruling out replay, Dependent-Key swaps, and suite downgrades.
4. `commit_barrier_consistency` — Causal ordering invariant proving `ServerCommitted < ClientCommitAckVerified < ClientSendAppData`.

## Running Tamarin Prover

> **Local Environment Status:** Native `tamarin-prover` is not packaged for Windows and Docker Desktop daemon is stopped in this local environment, so `quantumguard_handshake.spthy` is verified automatically on Linux GitHub Actions CI (`formal-verification-tamarin` job in `.github/workflows/ci.yml`) and via Docker on Linux/macOS/WSL2 hosts.

### Option A: Official Release Binary on Ubuntu / WSL2

```bash
sudo apt-get update && sudo apt-get install -y maude libgmp10 curl
curl -fL https://github.com/tamarin-prover/tamarin-prover/releases/download/1.12.0/tamarin-prover-1.12.0-linux64-ubuntu.tar.gz -o tamarin.tar.gz
sudo tar -xzf tamarin.tar.gz -C /usr/local/bin/
tamarin-prover --prove formal/quantumguard_handshake.spthy
```

### Option B: Docker Container One-Liner

Using a Tamarin image (`infsec/tamarin-prover:latest` on Docker Hub, or your local/mirrored `tamarinprover/tamarin-prover` image built from `ubuntu:24.04` + official `1.12.0` release):

```bash
docker run --rm -v "${PWD}/formal:/work" infsec/tamarin-prover:latest \
  --prove /work/quantumguard_handshake.spthy
```

For interactive GUI proof inspection on `http://localhost:3001`:

```bash
docker run --rm -p 3001:3001 -v "${PWD}/formal:/work" infsec/tamarin-prover:latest \
  interactive --interface="*4" /work/quantumguard_handshake.spthy
```
