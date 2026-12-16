# Secure voting prototype

A small electronic voting system that splits trust between separate roles. A **registrar** enrols voters, an **admin** runs the election, a **server** collects ballots and a group of **talliers** count them. Ballots are encrypted to an election key that no single tallier holds, and every ballot is signed by a voter key that the registrar has vouched for.

> I built this for a third-year security module at Lancaster University (November to December 2025). It's shared as a portfolio piece, so please don't reuse it for assessed work.

## How it works

```mermaid
flowchart LR
    R[Registrar] -->|signed voters.json<br/>and voter keys| S[Server]
    A[Admin] -->|election public key,<br/>signed open/close| S
    A -->|Shamir shares of the<br/>election private key| T[Talliers]
    V[Voter client] -->|ECIES-encrypted ballot,<br/>ECDSA-signed| S
    S -->|ballots.json| T
    T -->|reconstruct key from t shares,<br/>decrypt and count| Res[Result]
```

- **Registrar** (`registrar.py`): generates its own signing key and one key pair per voter, then signs the voter registry (`voters.json`). It can also split its own key with Shamir secret sharing.
- **Admin** (`admin.py`): creates the election key pair, splits the private key into *n* Shamir shares with threshold *t* for the talliers, signs the election metadata and signs the open and close commands.
- **Server** (`server.py`): an HTTP API. It refuses to start if the registry signature doesn't verify. For each ballot it checks that the voter is registered, verifies the voter's ECDSA signature over the ciphertext, and enforces one vote per voter.
- **Client** (`client.py`): fetches the election public key and candidate list, encrypts the ballot, signs it and submits it.
- **Tallier** (`tallier.py`): checks that the election is closed, reconstructs the election key from at least *t* shares (Lagrange interpolation), decrypts the ballots and counts them.
- **Support modules**: `crypto_utils.py` (keys, signatures, ECIES and optional at-rest encryption), `secret_sharing.py` (Shamir split and reconstruct) and `audit.py` (a hash-chained audit log, where each entry includes the hash of the one before).

## Cryptography

| Purpose | Choice |
|---|---|
| Curve | NIST P-256 (SECP256R1) |
| Signatures | ECDSA with SHA-256 |
| Ballot encryption | ECIES: ephemeral ECDH + HKDF + AES-GCM |
| Threshold decryption | Shamir secret sharing of the election key scalar over the P-256 group order |
| Keys at rest (optional) | AES-GCM with a `STORAGE_KEY` environment variable; key files are mode `0600` |
| Audit | SHA-256 hash-chained JSON lines |

## Threat model

I assessed the design with STRIDE. [`TRUST_BOUNDARY.md`](TRUST_BOUNDARY.md) covers trust boundaries and operational controls in more detail.

**What the design handles:**
- Forged ballots: each ballot must carry a valid signature from a key in the signed registry.
- A tampered voter registry: the server checks the registrar's signature at start-up and stops if it fails.
- A single rogue tallier: decryption needs at least *t* shares.
- Double voting during a running election.

**Known weaknesses** (deliberately left in scope for a prototype):
- **No TLS.** A man-in-the-middle or spoofed server could swap the election public key, and voter IDs and timing are visible on the network.
- **Trusted dealer.** The admin sees the full election key before splitting it, so one compromised admin defeats the threshold. Distributed key generation or verifiable secret sharing would fix this.
- **No replay protection.** Signed open and close commands carry no nonce or timestamp.
- **Voter IDs travel with ballots.** That protects ballot content but not participation, so the system isn't coercion-resistant. Blind signatures or a mix-net would be needed.
- **The audit log is hash-chained but not signed or anchored externally.** Someone with full access could regenerate a consistent chain.
- **No rate limiting on `/vote`.**
- **All roles share the same files and user,** so least privilege isn't enforced.

## Running it

It needs Python 3.10 or later and the `cryptography` package.

```bash
pip install -r requirements.txt
```

**End-to-end test.** This registers 20 voters, splits the registrar key 3-of-5, sets up 3 talliers with threshold 2, opens the election, casts 20 votes, closes the election, tallies and checks the result:

```bash
python3 test.py
```

**Manual run:**

```bash
python3 registrar.py init                  # registrar signing key and empty registry
python3 registrar.py register 5            # create 5 voters and sign voters.json
python3 admin.py init 5 3                  # election key, 5 tallier shares, threshold 3
python3 server.py &                        # starts on 127.0.0.1:5000
python3 admin.py open
python3 client.py vote voter_1 Al          # candidates: Al, Bob, Car
python3 admin.py close
python3 tallier.py
```

**Optional.** Split and reconstruct the registrar key:

```bash
python3 registrar.py split-key 5 3 shares
python3 registrar.py rec-key shares
```

**Clean up** generated keys, ballots and logs (this also stops the server):

```bash
./cleanup.sh -y
```

This is a teaching prototype. Don't use it for a real election.
