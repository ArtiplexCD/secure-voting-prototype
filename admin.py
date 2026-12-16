"""
This script provides functionality for the administrator to initialize
a new election, manage the election decryption key via Shamir secret
sharing, control the election lifecycle (open/close), and configure
policies. It signs all election metadata and administrative actions to
prevent tampering.

Commands:
    init <n_talliers> <threshold>
        Generate a system-wide ECC key pair for ballot encryption and
        split the private key scalar into `n_talliers` Shamir shares with
        a reconstruction threshold. Shares are written to the
        `tallier_shares/` directory as a JSON files.
        Saves the public key to `election_public.pem` and election metadata
        to `election_metadata.json` with an administrator signature. If the
        administrator has no signing key yet, one is created in
        `admin_priv.pem` and `admin_pub.pem`.

    open
        POST to /open on the voting server, signing the request with the
        admin signing key. Opens the election to allow voters to submit ballots.

    close
        POST to /close on the voting server, signing the request with the
        admin signing key. Closes the election to prevent further ballot
        submissions and allows tallying to begin.

    set-policy <key> <value>
        Set an election policy (e.g., one_vote_per_voter true/false) in the
        metadata while the election is closed. Updates and re-signs the
        election metadata.

Usage examples:
    python3 admin.py init 3 2
    python3 admin.py open
    python3 admin.py close
    python3 admin.py set-policy one_vote_per_voter false
"""

import json
import os
import sys
from pathlib import Path

from urllib import request, error

import crypto_utils
import secret_sharing
import audit

# Directories 
BASE_DIR = Path(__file__).resolve().parent
SHARES_DIR = BASE_DIR / "shares"
METADATA_FILE = BASE_DIR / "election_metadata.json"
PUBLIC_KEY_FILE = BASE_DIR / "election_public.pem"
TALLIER_SHARES_DIR = BASE_DIR / "tallier_shares"
ADMIN_PRIV_FILE = BASE_DIR / "admin_priv.pem"
ADMIN_PUB_FILE = BASE_DIR / "admin_pub.pem"


def load_or_create_admin_keys() -> crypto_utils.EllipticCurvePrivateKey:
    # Load the administrator's signing key or create a new one.
    if ADMIN_PRIV_FILE.exists() and ADMIN_PUB_FILE.exists():
        priv = crypto_utils.load_private_key_pem(str(ADMIN_PRIV_FILE))
        return priv
    
    # Generate a new signing key pair
    priv, pub = crypto_utils.generate_ec_keypair()
    crypto_utils.save_private_key_pem(priv, str(ADMIN_PRIV_FILE))
    crypto_utils.save_public_key_pem(pub, str(ADMIN_PUB_FILE))
    
    print(f"Generated admin signing key: {ADMIN_PRIV_FILE.name}")
    
    return priv


# Choose a Shamir prime p > d, I am using a simpler method. 
# I pick the next probable odd integer using prime check
def is_probable_prime(n: int, rounds: int = 8) -> bool:
    if n < 2:
        return False
    
    small_primes = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29]
    
    for p in small_primes:
        if n % p == 0:
            return n == p
        
    d2 = n - 1
    s = 0
    
    while d2 % 2 == 0:
        d2 //= 2
        s += 1
        
    for _ in range(rounds):
        a = os.urandom(8)
        # convert to integer in [2, n-2]
        a_int = int.from_bytes(a, 'big') % (n - 3) + 2
        x = pow(a_int, d2, n)
        
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break    
        else:
            return False
    return True


def init_election(n_talliers: int, threshold: int) -> None:
    # Initialise a new election by generating the system key and shares.
    if threshold > n_talliers:
        print("Threshold cannot be greater than number of talliers.")
        return
    
    TALLIER_SHARES_DIR.mkdir(exist_ok=True)
    
    # Generate ballot encryption key pair
    priv, pub = crypto_utils.generate_ec_keypair()
    
    # Extract integer value of private exponent 
    d = priv.private_numbers().private_value

    m = d + 1
    candidate = m if m % 2 == 1 else m + 1
    while not is_probable_prime(candidate):
        candidate += 2
    p = candidate
    
    shares = secret_sharing.generate_shares(d, n_talliers, threshold, p)
    
    # Save shares to files using JSON+hex serialization
    for (i, y) in shares:
            share_path = TALLIER_SHARES_DIR / f"share_{i}.txt"
            payload = {"index": i, "value": hex(y)}
            crypto_utils.save_bytes_encrypted_if_requested(str(share_path), json.dumps(payload).encode("utf-8"), mode=0o600)
            audit.audit("admin.init.write_share", {"share": share_path.name})
            print(f"Wrote share {i} to {share_path}")
        
    crypto_utils.save_public_key_pem(pub, str(PUBLIC_KEY_FILE))
    print(f"Public key saved to {PUBLIC_KEY_FILE}")
    
    # Save metadata with signature
    admin_priv = load_or_create_admin_keys()
    metadata = {
        "n_talliers": n_talliers,
        "threshold": threshold,
        "prime": str(p),
        "one_vote_per_voter": True,
        "public_key_file": PUBLIC_KEY_FILE.name,
    }
    
    meta_bytes = json.dumps(metadata, sort_keys=True).encode("utf-8")
    sig = crypto_utils.sign_message(admin_priv, meta_bytes)
    payload = {
        "metadata": metadata,
        "signature": sig.hex(),
    }
    
    with METADATA_FILE.open("w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    audit.audit("admin.init.metadata_written", {"metadata": METADATA_FILE.name})
    print(f"Election metadata saved to {METADATA_FILE}")


def post_empty(base_url: str, path: str, signature: bytes) -> None:
    # Send an empty POST request with admin signature header.
    url = f"{base_url}{path}"
    body = json.dumps({}).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        # include signature in hex for metadata authenticity
        "X-Admin-Signature": signature.hex(),
    }
    
    req = request.Request(url, data=body, headers=headers, method="POST")
    try:
        with request.urlopen(req, timeout=5) as resp:
            data = json.load(resp)
            print(json.dumps(data, indent=2))
    except error.HTTPError as e:
        try:
            raw = e.read().decode("utf-8")
            parsed = json.loads(raw)
            print(json.dumps(parsed, indent=2))
        except Exception:
            print(f"HTTP Error: {e.code}")
    except Exception as e:
        print(f"Request failed: {e}")


def set_policy(policy: str, value: str, base_url: str = "http://127.0.0.1:5000") -> None:
    # Set a policy in the election metadata (only allowed while election is closed).

    if not METADATA_FILE.exists():
        print("Metadata file not found; run init first.")
        return

    # Check server status to ensure election not open
    try:
        req = request.Request(f"{base_url}/status", method="GET")
        
        with request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            
            if data.get("open", False):
                print("Election is open; policy cannot be changed once voting has started.")
                return
            
    except Exception as e:
        print(f"Failed to query server status: {e}")
        return

    payload = json.loads(METADATA_FILE.read_text(encoding="utf-8"))
    metadata = payload.get("metadata", {})

    if policy != "one_vote_per_voter":
        print("Unsupported policy key. Supported: one_vote_per_voter")
        return

    val = value.lower()
    if val in ("1", "true", "yes", "on"):
        metadata["one_vote_per_voter"] = True
    elif val in ("0", "false", "no", "off"):
        metadata["one_vote_per_voter"] = False
    else:
        print("Unsupported value; use true/false")
        return

    # Re-sign metadata
    admin_priv = load_or_create_admin_keys()
    meta_bytes = json.dumps(metadata, sort_keys=True).encode("utf-8")
    sig = crypto_utils.sign_message(admin_priv, meta_bytes)
    new_payload = {"metadata": metadata, "signature": sig.hex()}
    METADATA_FILE.write_text(json.dumps(new_payload, indent=2), encoding="utf-8")
    
    print(f"Updated policy {policy} -> {metadata['one_vote_per_voter']}")
    audit.audit("admin.set_policy", {"key": policy, "value": metadata['one_vote_per_voter']})


def open_election(base_url: str) -> None:
    # Open the election by POSTing to /open and signing the request.
    admin_priv = load_or_create_admin_keys()
    sig = crypto_utils.sign_message(admin_priv, b"open")
    audit.audit("admin.open.request", {})
    post_empty(base_url, "/open", sig)
    audit.audit("admin.open.sent", {})


def close_election(base_url: str) -> None:
    # Close the election by POSTing to /close and signing the request.
    admin_priv = load_or_create_admin_keys()
    sig = crypto_utils.sign_message(admin_priv, b"close")
    audit.audit("admin.close.request", {})
    post_empty(base_url, "/close", sig)
    audit.audit("admin.close.sent", {})


def usage() -> None:
    print("Usage:")
    print("  python3 admin.py init <n_talliers> <threshold>")
    print("  python3 admin.py open [base_url]")
    print("  python3 admin.py close [base_url]")


def main() -> None:
    if len(sys.argv) < 2:
        usage()
        return
    
    cmd = sys.argv[1]
    if cmd == "init":
        if len(sys.argv) != 4:
            print("init requires n_talliers and threshold arguments")
            return
        
        n = int(sys.argv[2])
        t = int(sys.argv[3])
        
        init_election(n, t)
        
    elif cmd == "open":
        base_url = "http://127.0.0.1:5000"
        open_election(base_url)
        
    elif cmd == "close":
        base_url = "http://127.0.0.1:5000"
        close_election(base_url)
        
    elif cmd == "set-policy":
        if len(sys.argv) != 4:
            print("Usage: python3 admin.py set-policy one_vote_per_voter true|false")
            return
        
        policy = sys.argv[2]
        value = sys.argv[3]
        set_policy(policy, value)
        
    else:
        usage()


if __name__ == "__main__":
    main()