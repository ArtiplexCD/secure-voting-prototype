"""
Client for submitting encrypted signed ballots over HTTP.

Provides:
    vote(base_url, voter_id, candidate): Encrypts and signs a ballot, submits to server.
    check_status(base_url): Queries election status (open/closed).

Usage:
    python3 client.py vote <voter_id> <candidate>
    python3 client.py status
"""


import base64
import json
import sys
from pathlib import Path
from typing import Tuple

from urllib import request, error

import crypto_utils
import audit


# Directory where voter private keys are stored
BASE_DIR = Path(__file__).resolve().parent
VOTER_KEYS_DIR = BASE_DIR / "voter_keys"


def get_json(url: str) -> Tuple[int, dict]:
    # Fetch a JSON response from the given URL and returns (code, data)
    req = request.Request(url, method="GET")
    try:
        with request.urlopen(req, timeout=5) as resp:
            code = resp.getcode()
            data = json.loads(resp.read().decode("utf-8"))
            return code, data
        
    except error.HTTPError as e:
        try:
            raw = e.read().decode("utf-8")
            parsed = json.loads(raw)
            return e.code, parsed
        
        except Exception:
            return e.code, {"error": f"HTTP error: {e.code}"}
        
    except Exception as exc:
        return 0, {"error": str(exc)}


def post_json(url: str, payload: dict) -> Tuple[int, dict]:
    # POST a JSON payload to the given URL and returns (code, data).
    body = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    req = request.Request(url, data=body, headers=headers, method="POST")
    
    try:
        with request.urlopen(req, timeout=5) as resp:
            code = resp.getcode()
            data = json.loads(resp.read().decode("utf-8"))
            return code, data
        
    except error.HTTPError as e:
        try:
            raw = e.read().decode("utf-8")
            parsed = json.loads(raw)
            return e.code, parsed
        
        except Exception:
            return e.code, {"error": f"HTTP error: {e.code}"}
        
    except Exception as exc:
        return 0, {"error": str(exc)}


def load_voter_priv(voter_id: str) -> crypto_utils.EllipticCurvePrivateKey:
    pem_path = VOTER_KEYS_DIR / f"{voter_id}.pem"
    if not pem_path.exists():
        raise FileNotFoundError(f"Voter key not found: {pem_path}")
    
    return crypto_utils.load_private_key_pem(str(pem_path))


def encrypt_ballot(pub_pem: str, candidate: str) -> Tuple[bytes, bytes, bytes]:
    from cryptography.hazmat.primitives import serialization
    
    public_key = serialization.load_pem_public_key(pub_pem.encode("utf-8"))
    
    # Encrypt using crypto_utils.encrypt_ecies
    eph_pub, nonce, ciphertext = crypto_utils.encrypt_ecies(public_key, candidate.encode("utf-8"))
    return eph_pub, nonce, ciphertext


def sign_ballot(priv_key: crypto_utils.EllipticCurvePrivateKey, eph_pub: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    message = eph_pub + nonce + ciphertext
    return crypto_utils.sign_message(priv_key, message)


def vote(base_url: str, voter_id: str, candidate: str) -> None:
    audit.audit("client.vote.submit", {"voter_id": voter_id, "candidate": candidate})
    
    # Fetch election public key
    code, data = get_json(f"{base_url}/public_key")
    if code != 200:
        print(f"Failed to fetch election public key: {data.get('error')}")
        return
    
    pub_pem = data.get("public_key_pem")
    candidates = data.get("candidates")
    
    # Validate candidate against authorized list
    if isinstance(candidates, list):
        if candidate not in candidates:
            print(f"Invalid candidate: {candidate}. Valid candidates: {', '.join(candidates)}")
            return
        
    if not isinstance(pub_pem, str):
        print("Invalid public key response")
        return
    
    try:
        eph_pub, nonce, ciphertext = encrypt_ballot(pub_pem, candidate) 
    except Exception as e:
        print(f"Encryption failed: {e}")
        return
    
    try:
        priv = load_voter_priv(voter_id)
    except Exception as e:
        print(str(e))
        return
    
    sig = sign_ballot(priv, eph_pub, nonce, ciphertext)
    
    payload = {
        "voter_id": voter_id,
        "ephemeral_pub": base64.b64encode(eph_pub).decode("utf-8"),
        "nonce": base64.b64encode(nonce).decode("utf-8"),
        "ciphertext": base64.b64encode(ciphertext).decode("utf-8"),
        "signature": base64.b64encode(sig).decode("utf-8"),
    }
    
    code, resp = post_json(f"{base_url}/vote", payload)
    
    if code == 200:
        audit.audit("client.vote.success", {"voter_id": voter_id, "candidate": candidate})
    else:
        audit.audit("client.vote.failed", {"voter_id": voter_id, "candidate": candidate, "http_code": code})
    
    print(json.dumps(resp, indent=2))


def check_status(base_url: str) -> None:
    code, data = get_json(f"{base_url}/status")
    
    if code != 200:
        print(data.get("error"))
        
    else:
        print(json.dumps(data, indent=2))


def usage() -> None:
    print("Usage:")
    print("  python3 client.py vote <voter_id> <candidate>")
    print("  python3 client.py status")


def main() -> None:
    if len(sys.argv) < 2:
        usage()
        return
    
    cmd = sys.argv[1]
    
    base_url = "http://127.0.0.1:5000"
    
    if cmd == "vote":
        if len(sys.argv) < 4:
            usage()
            return
        
        voter_id = sys.argv[2]
        candidate = sys.argv[3]
            
        vote(base_url, voter_id, candidate)
        
    elif cmd == "status":
        check_status(base_url)
        
    else:
        usage()


if __name__ == "__main__":
    main()