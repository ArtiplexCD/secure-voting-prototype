# Trust Boundaries and Operational Notes

This document provides a comprehensive analysis of trust boundaries, security assumptions,
and operational controls for the Secure Voting System prototype. It is intended to help
operators, auditors, and developers understand where trust is placed and which controls
are critical for secure operation.

## Critical Trust Boundaries

### 1. Registrar Component (`registrar.py`)

**Role**: Manages voter enrollment, generates voter keypairs, and signs the voter registry.

**High-value secrets**:
- `registrar_priv.pem`: The registrar's ECDSA signing key (P-256). Used to sign `voters.json`.
  - Protection: Filesystem permissions (mode `0600`, owner-only).
  - Sensitive because: Compromise allows attacker to forge voter registry or issue fraudulent voter keys.
  - Alternative protection: At-rest encryption via `STORAGE_KEY` environment variable.
  - Shamir sharing: Can be split into n shares with threshold t via `split-key` command (prototype trusted-dealer model).

**Lower-value artifacts**:
- `voters.json`: Plaintext registry of voter identities and public keys. Signed by registrar.
- `voters_signature.json`: ECDSA signature over `voters.json` and reference to registrar public key.
- `voter_keys/*.pem`: Individual voter private keys (one per voter). Each is protected with mode `0600`.
  - Sensitive because: Compromised voter key allows impersonation of that voter (forge ballot signatures).
  - Must be distributed securely to voters (out-of-band, not over network in this prototype).

**Audit logging**:
- `registrar.init.generate_key`: Registrar key generation
- `registrar.sign_voters_db`: Voter database signing with voter count
- `registrar.split.write_share` / `registrar.split.deleted_original`: Shamir split operations
- `registrar.reconstruct_key`: Shamir reconstruction with share count
- `registrar.register.voter`: Per-voter registration events

---

### 2. Admin Component (`admin.py`)

**Role**: Initializes elections, manages election decryption key via Shamir shares, controls election lifecycle.

**High-value secrets**:
- `admin_priv.pem`: Admin's ECDSA signing key (P-256). Used to sign `/open` and `/close` requests.
  - Protection: Filesystem permissions (mode `0600`, owner-only).
  - Sensitive because: Compromise allows unauthorized election open/close.
  - Alternative: At-rest encryption via `STORAGE_KEY`.

**Election key materials**:
- `election_public.pem`: Public encryption key (P-256) for ballot encryption. Not secret but critical for integrity.
- `tallier_shares/share_*.txt`: Shamir shares of the election private key scalar (split over prime p from metadata).
  - Each share is protected with mode `0600`.
  - Can be encrypted at rest via `STORAGE_KEY`.
  - Prototype uses trusted-dealer model (admin splits key, no VSS/DKG verification).

**Election metadata**:
- `election_metadata.json`: Contains n_talliers, threshold, prime (p), one_vote_per_voter policy, and admin signature.
  - Signature ensures authenticity and prevents tampering.

**Audit logging**:
- `admin.init.write_share` / `admin.init.metadata_written`: Election setup
- `admin.open.request` / `admin.open.sent`: Election open lifecycle
- `admin.close.request` / `admin.close.sent`: Election close lifecycle
- `admin.set_policy`: Policy changes (e.g., toggle one_vote_per_voter)

---

### 3. Server Component (`server.py`)

**Role**: HTTP service that collects encrypted signed ballots, enforces one-vote-per-voter policy, and verifies voter identity.

**Critical verification**:
- Voter list signature verification: On startup, server loads `voters.json` and verifies its signature using registrar public key from `registrar_pub.pem` or from signature file reference.
  - If verification fails: Server refuses to start (SystemExit).
  - Audit: `server.votersig.failed` (failure) / `server.votersig.success` (success).
- Admin signature verification: For `/open` and `/close`, verifies signature over message bytes (`b"open"` or `b"close"`).
  - Uses `admin_pub.pem` loaded at startup.

**Ballot storage**:
- `ballots.json`: JSON array of encrypted+signed ballots. Each ballot is a dictionary with:
  - `voter_id`: Voter identifier
  - `ephemeral_pub`: Base64-encoded ephemeral public key (for ECIES)
  - `nonce`: Base64-encoded AES-GCM nonce
  - `ciphertext`: Base64-encoded encrypted candidate choice
  - `signature`: Base64-encoded ballot signature (signed by voter)

**State enforcement**:
- `election_open` flag: Tracks election status. Votes rejected when False.
- One-vote-per-voter: Checked in-memory (per `VotingServer` instance) against `ballots` list.
  - Policy is configurable via metadata but defaults to True (enabled).
  - Revote attempt logged as `server.vote.revote_rejected`.

**Audit logging**:
- `server.votersig.success` / `server.votersig.failed`: Startup voter list verification
- `server.open.success` / `server.open.failed`: Election open with reason
- `server.close.success` / `server.close.failed`: Election close with reason
- `server.vote.accepted`: Ballot received (with voter_id and ballot count)
- `server.vote.revote_rejected`: Revote attempt (voter_id)

**Limitations**:
- No transport-layer security (HTTP, not HTTPS).
  - Ballots are encrypted end-to-end (ECIES), but metadata and status endpoints are unencrypted.
  - In production: Use reverse proxy with TLS termination.
- One-vote-per-voter is in-memory only within a single server process.
  - If server restarts, policy is enforced against `ballots.json` on disk, but in-memory state is reset.
  - Multi-server deployments would require distributed coordination.

---

### 4. Client Component (`client.py`)

**Role**: Encrypts and signs ballots on behalf of voters, submits over HTTP.

**Voter authentication**:
- Loads voter private key from `voter_keys/<voter_id>.pem`.
- Signs ballot (message = ephemeral_pub || nonce || ciphertext) with voter's ECDSA key.
- Server verifies signature using voter's public key from `voters.json`.

**Ballot encryption (ECIES)**:
- Encrypts candidate choice using election public key via ECIES:
  - Ephemeral P-256 keypair generated per ballot.
  - Shared secret derived via ECDH + HKDF (SHA-256).
  - Plaintext encrypted with AES-256-GCM.
- Submits encrypted+signed ballot to `/vote` endpoint.

**Audit logging**:
- `client.vote.submit`: Vote submission initiated
- `client.vote.success`: Vote accepted
- `client.vote.failed`: Vote rejected (with HTTP code)

---

### 5. Tallier Component (`tallier.py`)

**Role**: After election closes, reconstructs election private key from Shamir shares, decrypts ballots, and produces tally.

**Key reconstruction**:
- Loads at least threshold shares from `tallier_shares/` (or `shares/` if tallier_shares not available).
- Reconstructs private key scalar via Lagrange interpolation over prime p.
- Derives EC private key using `ec.derive_private_key(scalar, SECP256R1)`.
- Audit: `tallier.load_shares` (with count/threshold), `tallier.reconstruct_key` (with share count).

**Ballot decryption**:
- Decrypts each ballot's ciphertext using reconstructed private key via ECIES decryption.
- Expects plaintext to be UTF-8 candidate string.
- Logs failed decryptions with voter_id and error.

**Tally production**:
- Counts votes per candidate.
- Prints results: "Election results:" followed by "  <candidate>: <count>" lines.
- Audit: `tallier.tally_complete` with ballots_processed and candidate list.

**Limitations**:
- Election status check: Requires server to be running and `/status` endpoint to report `open: false`.
  - If server is unavailable, tallier will not proceed (defensive).
- No integrity check of ballots.json during decryption.
  - Silently skips ballots that cannot be decrypted instead of aborting.

---

## Operational Controls Implemented

### File Permissions

- Private keys (`registrar_priv.pem`, `admin_priv.pem`, `voter_keys/*.pem`): Mode `0600` (owner-only read/write).
- Share files (`shares/share_*.txt`, `tallier_shares/share_*.txt`): Mode `0600`.
- Public keys (`registrar_pub.pem`, `admin_pub.pem`, `election_public.pem`): Mode `0644` (world-readable).
- Sensitive data files (`voters.json`, `ballots.json`, `election_metadata.json`): Stored as plaintext JSON.

### At-Rest Encryption (Optional)

- Environment variable `STORAGE_KEY`: 256-bit AES key in hex (e.g., `STORAGE_KEY=0x1234...abcd`).
- When set, private keys and shares are encrypted on write using AES-256-GCM with random 12-byte nonce.
- Nonce is prepended to ciphertext on disk (nonce || ciphertext).
- On load, key is decrypted using same `STORAGE_KEY`.
- If decryption fails or key is wrong, an exception is raised (hard failure).

**Usage example**:
```bash
export STORAGE_KEY=$(python3 -c "import os; print(os.urandom(32).hex())")
python3 registrar.py init  # Keys will be encrypted
```

### Audit Logging

**Format**: JSON-line log at `audit.log`. Each entry contains:
- `ts`: ISO 8601 timestamp (UTC, second precision, `Z` suffix).
- `user`: OS user running the process.
- `pid`: Process ID.
- `action`: Human-readable action identifier (e.g., `registrar.sign_voters_db`).
- `details`: Dictionary of context-specific fields.
- `hash`: SHA-256 hash of entry (excluding `prev_hash`).
- `prev_hash`: SHA-256 hash of previous entry (hash chaining).

**Hash chain verification**: Can be verified using `audit.verify_audit_log()` to detect tampering (insertion, deletion, modification).

**Key operations logged**:
- Registrar: key generation, voter registration, signing, splits, reconstructions.
- Admin: election init, metadata writes, open/close requests.
- Server: startup voter list verification, ballot acceptance, revote rejection, admin signature failures.
- Tallier: share loading, key reconstruction, decryption failures, tally completion.
- Client: vote submissions, successes, failures.

**Retention**: Audit logs are append-only but not cryptographically signed. Should be:
- Collected periodically and stored securely.
- Rotated to prevent unbounded growth.
- Verified for integrity via hash chain checks.

---

## Security Assumptions & Limitations

### Trusted Components (Assumptions)

1. **Filesystem**: Assumes POSIX-compliant filesystem with enforced file permissions.
   - Threat: Root/admin can bypass permissions.
   - Mitigation: Use full-disk encryption + OS-level MAC (SELinux, AppArmor).

2. **Operating System**: Assumes OS enforces process isolation and user permissions.
   - Threat: Malicious process running as same user can read/write files.
   - Mitigation: Run components under different OS users with strict capability restrictions.

3. **Cryptography library**: Assumes `cryptography` (PyCA) is correctly implemented.
   - Uses P-256 ECDSA (NIST approved curve) and AES-256-GCM (standard symmetric cipher).
   - No custom crypto implementations.

4. **Network isolation (optional but recommended)**:
   - If using `STORAGE_KEY`, assume env var is delivered securely (not exposed in process listing, logs, etc.).
   - Assume server and tallier are run on isolated/trusted network (no production TLS in prototype).

### Known Limitations

1. **No transport-layer security**:
   - HTTP endpoints are unencrypted (no HTTPS).
   - Ballot content is encrypted (ECIES), but metadata (voter list, status) is plaintext.
   - **Mitigation**: Deploy behind TLS reverse proxy (nginx, HAProxy) in production.

2. **Trusted-dealer model for Shamir shares**:
   - Admin generates shares and distributes them without verification (VSS/DKG).
   - A malicious admin could generate biased shares that leak information.
   - **Mitigation for production**: Implement Verifiable Secret Sharing (VSS) or Distributed Key Generation (DKG).

3. **One-vote-per-voter is in-memory**:
   - Enforced per `VotingServer` instance during election.
   - If server is restarted, only `ballots.json` on disk is consulted (no in-memory cache).
   - Multi-process deployments would require shared state (database or distributed coordination).
   - **Mitigation**: Use single-threaded, single-process server or implement distributed ballot log.

4. **STORAGE_KEY delivery**:
   - Must be delivered to environment (env var, config file, HSM, etc.).
   - If env var is used, key is exposed in `/proc/<pid>/environ` and process listings.
   - **Mitigation**: Use HSM, OS keystore, or secure enclave (e.g., AWS KMS, Azure Key Vault).

5. **Audit log not cryptographically signed**:
   - Hash chain detects tampering but not authenticity.
   - A malicious actor with write access to `audit.log` can forge entries.
   - **Mitigation**: Write audit logs to append-only storage (e.g., blockchain, immutable cloud storage, syslog).

6. **No protection against side-channel attacks**:
   - Timing attacks, cache attacks, etc., are not mitigated.
   - **Note**: This is a prototype; production systems should include countermeasures.

7. **Shamir reconstruction is over a modulus p, not cryptographically secure**:
   - The prime p is chosen as the next probable odd integer > d (election key).
   - This differs from standard practice (use a large cryptographic prime).
   - The system is mathematically correct but less tested than standard Shamir over large primes.

8. **No replay protection**:
   - Admin signatures for `/open` and `/close` are over fixed messages (`b"open"`, `b"close"`).
   - A replay attack could re-open a closed election (if network traffic is captured and replayed).
   - **Mitigation**: Implement challenge-response or timestamp-based nonces in admin messages.

9. **Ballot encryption is non-homomorphic**:
   - Ballots cannot be tallied without decryption.
   - A fully homomorphic scheme would allow secure tallying without decryption, but is not used here.

---

## Operational Checklist

### Pre-Election

- [ ] Generate registrar keys: `python3 registrar.py init`
- [ ] (Optional) Split registrar key: `python3 registrar.py split-key <n> <t> shares`
- [ ] (Optional) Test reconstruction: `python3 registrar.py rec-key shares/` and verify `registrar_priv.pem` matches original
- [ ] Register voters: `python3 registrar.py register <count>`
- [ ] Verify `voters.json` exists and is signed (`voters_signature.json`)
- [ ] Distribute voter private keys securely (not shown in this prototype)
- [ ] Initialize election: `python3 admin.py init <n_talliers> <threshold>`
- [ ] Verify `election_public.pem` and `election_metadata.json` exist
- [ ] Distribute tallier shares securely to each tallier (not shown in prototype)
- [ ] Start server: `python3 server.py <host> <port>`
- [ ] Verify server startup message includes "Voter list signature verified successfully"
- [ ] Set `STORAGE_KEY` if at-rest encryption is desired (optional)

### During Election

- [ ] Open election: `python3 admin.py open`
- [ ] Monitor `audit.log` for unexpected events
- [ ] Monitor server logs for errors or warnings
- [ ] Verify ballots are being recorded: Check `/ballots` endpoint or `ballots.json` file

### Post-Election

- [ ] Close election: `python3 admin.py close`
- [ ] Retrieve tallier shares from each tallier (collected/combined securely)
- [ ] Run tally: `python3 tallier.py`
- [ ] Verify tally output includes all expected candidates and vote counts
- [ ] Audit log: Verify hash chain integrity using `audit.verify_audit_log()`
- [ ] Archive `audit.log`, `ballots.json`, and `election_metadata.json` for audit purposes
- [ ] Clean up sensitive files: `scripts/cleanup.sh -y` (or manually `rm -rf shares/ voter_keys/ *.pem *.json`)

---

## Recommended Improvements for Production

1. **Transport security**: Deploy behind TLS reverse proxy (nginx with self-signed or CA-signed certificates).
2. **Secret management**: Use AWS Secrets Manager, Azure Key Vault, HashiCorp Vault, or OS keystore instead of env var for `STORAGE_KEY`.
3. **Verifiable Secret Sharing**: Implement VSS or DKG to eliminate trusted-dealer assumption.
4. **Distributed ballot log**: Use a blockchain, Git, or append-only database for one-vote-per-voter enforcement across multiple servers.
5. **Cryptographically signed audit logs**: Integrate with syslog (rsyslog) or use a dedicated audit logging service (e.g., Auditbeat).
6. **Threat modeling**: Conduct formal threat modeling with security architects and stakeholders.
7. **Penetration testing**: Engage external security auditors for code review and penetration testing.
8. **Hardware security module (HSM)**: Store private keys in HSM with cryptographic operations performed in hardware.
9. **Replay protection**: Add nonce/timestamp to admin messages for `/open` and `/close`.
10. **Rate limiting**: Add rate limiting to `/vote` endpoint to prevent denial-of-service.

---

## Questions & Further Discussion

- **Q: Can I run multiple server instances?** A: Not safely in this prototype (one-vote-per-voter is in-memory only). Use a single server or add distributed coordination.
- **Q: How do I back up the election key?** A: The reconstructed `registrar_priv.pem` (or its shares) should be backed up after each split/reconstruction. Use encrypted, off-site storage.
- **Q: What if a tallier loses their share?** A: If fewer than threshold shares are available, the election key cannot be reconstructed. Ensure shares are replicated securely before deletion.
- **Q: Can I change the one-vote-per-voter policy mid-election?** A: No, policy changes require election to be closed: `python3 admin.py set-policy one_vote_per_voter false`
- **Q: Is the prototype suitable for production?** A: No. Use for education, prototyping, and research only. For production, add the recommended improvements above.

---

*Last updated: December 5, 2025*
