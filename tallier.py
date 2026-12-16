"""
After the election closes, talliers collaborate to decrypt the
collected ballots and produce the final tally. This script
performs reconstruction of the election decryption key using
Shamir shares, decryption of ECIES ballots, and counting of votes.

Usage:
    python3 tallier.py

The script will automatically load all share files in the "shares"
directory. If fewer than the threshold number of shares are
present, reconstruction will fail.
"""

import base64
import json
from pathlib import Path
from typing import Dict, List, Tuple

from cryptography.hazmat.primitives.asymmetric import ec

import secret_sharing
import crypto_utils
import audit
from helpers import load_shares_from_dir
from urllib import request, error

# Paths relative to module
BASE_DIR = Path(__file__).resolve().parent
SHARES_DIR = BASE_DIR / "shares"
# Prefer tallier_shares if present (created by admin init); fall back to registrar shares
TALLIER_SHARES_DIR = BASE_DIR / "tallier_shares"
METADATA_FILE = BASE_DIR / "election_metadata.json"
PUBLIC_KEY_FILE = BASE_DIR / "election_public.pem"
BALLOTS_FILE = BASE_DIR / "ballots.json"


def load_metadata() -> Tuple[int, int, int]:
    # Return (n_talliers, threshold, prime) from metadata file
    if not METADATA_FILE.exists():
        raise RuntimeError("Metadata file not found; run admin init first.")
    
    data = json.loads(METADATA_FILE.read_text(encoding="utf-8"))
    meta = data.get("metadata", {})
    n_talliers = int(meta.get("n_talliers"))
    threshold = int(meta.get("threshold"))
    prime = int(meta.get("prime"))
    
    return n_talliers, threshold, prime


def load_shares(threshold: int) -> List[secret_sharing.Share]:
    shares: List[secret_sharing.Share] = []
    shares_dir = TALLIER_SHARES_DIR if TALLIER_SHARES_DIR.exists() and any(TALLIER_SHARES_DIR.glob("share_*.txt")) else SHARES_DIR
    shares = load_shares_from_dir(shares_dir)
    if len(shares) < threshold:
        raise RuntimeError(f"Not enough shares; need {threshold}, found {len(shares)}")
    audit.audit("tallier.load_shares", {"num_shares": len(shares), "threshold": threshold})
    return shares[:threshold]


def reconstruct_private_key(shares: List[secret_sharing.Share], prime: int) -> ec.EllipticCurvePrivateKey:
    d = secret_sharing.reconstruct(shares, prime)
    
    priv = ec.derive_private_key(d, ec.SECP256R1())
    
    audit.audit("tallier.reconstruct_key", {"num_shares": len(shares)})
    return priv


def decrypt_ballot(priv: ec.EllipticCurvePrivateKey, ballot: Dict) -> str:
    try:
        eph_pub_bytes = base64.b64decode(ballot["ephemeral_pub"])
        nonce = base64.b64decode(ballot["nonce"])
        ciphertext = base64.b64decode(ballot["ciphertext"])
        plaintext = crypto_utils.decrypt_ecies(priv, eph_pub_bytes, nonce, ciphertext)
        
        return plaintext.decode("utf-8")
    except Exception as e:
        audit.audit("tallier.decrypt_ballot.failed", {"error": str(e), "voter_id": ballot.get("voter_id")})
        raise


def tally_votes() -> None:
    try:
        req = request.Request(f"http://127.0.0.1:5000/status", method="GET")
        with request.urlopen(req, timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if data.get("open", True):
                print("Election is still open — tallying is not permitted until it is closed.")
                return
            
    except error.HTTPError as e:
        print(f"Failed to query server status: HTTP {e.code}")
        return
    
    except Exception as e:
        print(f"Failed to query server status: {e}")
        return

    n_talliers, threshold, prime = load_metadata()
    shares = load_shares(threshold)
    priv_key = reconstruct_private_key(shares, prime)
    
    if not BALLOTS_FILE.exists():
        print("No ballots found.")
        return
    ballots = json.loads(BALLOTS_FILE.read_text(encoding="utf-8"))
    
    tally: Dict[str, int] = {}
    for ballot in ballots:
        try:
            candidate = decrypt_ballot(priv_key, ballot)
        except Exception as e:
            print(f"Failed to decrypt ballot for voter {ballot.get('voter_id')}: {e}")
            continue
        tally[candidate] = tally.get(candidate, 0) + 1
        
    print("Election results:")
    for candidate, count in tally.items():
        print(f"  {candidate}: {count}")
        
    audit.audit("tallier.tally_complete", {"ballots_processed": len(ballots), "candidates": list(tally.keys())})
    print(f"Total ballots: {len(ballots)}")


def main() -> None:
    tally_votes()


if __name__ == "__main__":
    main()