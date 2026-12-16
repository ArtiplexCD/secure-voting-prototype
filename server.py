"""
This HTTP server coordinates the voting process by collecting encrypted and
signed ballots from voters while the election is open. It verifies voter
identity and ballot signatures, enforces one-vote-per-voter policy, and
stores ballots for later decryption and tallying.

The server exposes endpoints for:
    - /public_key (GET): Retrieve the election's public key and candidate list
    - /status (GET): Check if election is open or closed
    - /open (POST): Open the election (requires valid admin signature)
    - /close (POST): Close the election (requires valid admin signature)
    - /vote (POST): Submit an encrypted signed ballot
    - /ballots (GET): Debug endpoint to list collected ballots

The server verifies voter list signatures using the registrar's public key
to ensure ballot authenticity. It rejects votes from unknown voters, accepts
ballots only when election is open, and enforces one-vote-per-voter policy
to prevent ballot stuffing (configurable via metadata).

Usage:
    python3 server.py 
"""

import base64, json, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse
from pathlib import Path
from typing import Dict, List

from cryptography.hazmat.primitives import serialization

import crypto_utils, audit

# Paths relative to module
BASE_DIR = Path(__file__).resolve().parent
PUBLIC_KEY_FILE = BASE_DIR / "election_public.pem"
ADMIN_PUB_FILE = BASE_DIR / "admin_pub.pem"
VOTERS_DB_FILE = BASE_DIR / "voters.json"
BALLOTS_FILE = BASE_DIR / "ballots.json"
METADATA_FILE = BASE_DIR / "election_metadata.json"
CANDIDATES = ["Al", "Bob", "Car"]

# Voter signature file written by registrar
VOTERS_SIG_FILE = BASE_DIR / "voters_signature.json"
REGISTRAR_PUB_DEFAULT = BASE_DIR / "registrar_pub.pem"

class VotingServer:
    def __init__(self) -> None:
        self.election_open: bool = False
        self.voters: Dict[str, str] = {}
        self.ballots: List[Dict] = []
        self.one_vote_per_voter: bool = True
        self.load_voters()
        self.load_ballots()
        self.admin_pub = None
        self.load_admin_key()
        self.load_metadata()


    def load_voters(self) -> None:
        if VOTERS_DB_FILE.exists():
            # Verify the voters DB using the registrar signature
            try:
                voters_bytes = VOTERS_DB_FILE.read_bytes()
                
                if VOTERS_SIG_FILE.exists():
                    sig_payload = json.loads(VOTERS_SIG_FILE.read_text(encoding="utf-8"))
                    sig_hex = sig_payload.get("signature", "")
                    reg_pub_name = sig_payload.get("registrar_pub")

                    if not isinstance(sig_hex, str) or not sig_hex:
                        print("[server] Invalid voters signature file: missing signature")
                        raise SystemExit(1)

                    try:
                        signature = bytes.fromhex(sig_hex)
                    except Exception:
                        print("[server] Invalid signature encoding in voters_signature.json")
                        raise SystemExit(1)

                    # Determine registrar public key path
                    reg_pub_path = None
                    if isinstance(reg_pub_name, str):
                        candidate = BASE_DIR / reg_pub_name
                        
                        if candidate.exists():
                            reg_pub_path = candidate
                            
                    if reg_pub_path is None and REGISTRAR_PUB_DEFAULT.exists():
                        reg_pub_path = REGISTRAR_PUB_DEFAULT

                    if reg_pub_path is None:
                        print("[server] Registrar public key not found for signature verification")
                        raise SystemExit(1)

                    # Load registrar public key and verify signature
                    with open(reg_pub_path, "rb") as f:
                        reg_pub = serialization.load_pem_public_key(f.read())

                    if not crypto_utils.verify_signature(reg_pub, signature, voters_bytes):
                        print("[server] Voter list signature verification FAILED — refusing to start")
                        audit.audit("server.votersig.failed", {"registrar_pub": str(reg_pub_path)})
                        raise SystemExit(1)
                    
                    else:
                        print("[server] Voter list signature verified successfully")
                        audit.audit("server.votersig.success", {"registrar_pub": str(reg_pub_path)})

                # If no signature present, warn and continue (but load voters)
                self.voters = json.loads(voters_bytes.decode("utf-8"))
            except SystemExit:
                raise
            except Exception as e:
                print(f"[server] Failed to load voters database: {e}")
                self.voters = {}
        else:
            self.voters = {}


    def load_ballots(self) -> None:
        if BALLOTS_FILE.exists():
            self.ballots = json.loads(BALLOTS_FILE.read_text(encoding="utf-8"))
        else:
            self.ballots = []


    def save_ballots(self) -> None:
        BALLOTS_FILE.write_text(json.dumps(self.ballots, indent=2), encoding="utf-8")


    def load_admin_key(self) -> None:
        if ADMIN_PUB_FILE.exists():
            with open(ADMIN_PUB_FILE, "rb") as f:
                self.admin_pub = serialization.load_pem_public_key(f.read())
        else:
            self.admin_pub = None


    def load_metadata(self) -> None:
        try:
            if METADATA_FILE.exists():
                data = json.loads(METADATA_FILE.read_text(encoding="utf-8"))
                meta = data.get("metadata", {})
                self.one_vote_per_voter = bool(meta.get("one_vote_per_voter", True))
                
            else:
                self.one_vote_per_voter = True
                
        except Exception:
            self.one_vote_per_voter = True


    def verify_admin_signature(self, signature_hex: str, message: bytes) -> bool:
        if not self.admin_pub:
            return False
        
        try:
            signature = bytes.fromhex(signature_hex)
            
        except Exception:
            return False
        
        return crypto_utils.verify_signature(self.admin_pub, signature, message)


    def handle_open(self, headers: Dict[str, str]):
        sig_hex = headers.get("X-Admin-Signature", "")
        
        if not self.verify_admin_signature(sig_hex, b"open"):
            audit.audit("server.open.failed", {"reason": "invalid_signature"})
            return 401, {"error": "Invalid admin signature"}
        
        self.election_open = True
        audit.audit("server.open.success", {})
        return 200, {"message": "Election opened", "open": True, "status": "open"}


    def handle_close(self, headers: Dict[str, str]):
        sig_hex = headers.get("X-Admin-Signature", "")
        
        if not self.verify_admin_signature(sig_hex, b"close"):
            audit.audit("server.close.failed", {"reason": "invalid_signature"})
            return 401, {"error": "Invalid admin signature"}
        
        self.election_open = False
        audit.audit("server.close.success", {})
        return 200, {"message": "Election closed", "open": False, "status": "closed"}


    def handle_public_key(self):
        if not PUBLIC_KEY_FILE.exists():
            return 404, {"error": "Election public key not found"}
        
        pem = PUBLIC_KEY_FILE.read_text(encoding="utf-8")
        
        return 200, {"public_key_pem": pem, "candidates": CANDIDATES}


    def handle_vote(self, data: Dict):
        voter_id = data.get("voter_id")
        eph_pub_b64 = data.get("ephemeral_pub")
        nonce_b64 = data.get("nonce")
        ciphertext_b64 = data.get("ciphertext")
        signature_b64 = data.get("signature")
        
        if not isinstance(voter_id, str) or not all(isinstance(x, str) for x in [eph_pub_b64, nonce_b64, ciphertext_b64, signature_b64]):
            return 400, {"error": "Bad Request"}
        
        if voter_id not in self.voters:
            return 401, {"error": "Unknown voter"}
        
        if not self.election_open:
            return 403, {"error": "Election is closed"}
        
        self.load_metadata()
        try:
            eph_pub_bytes = base64.b64decode(eph_pub_b64)
            nonce = base64.b64decode(nonce_b64)
            ciphertext = base64.b64decode(ciphertext_b64)
            signature = base64.b64decode(signature_b64)
            
        except Exception:
            return 400, {"error": "Invalid base64 encoding"}
        
        voter_pem = self.voters[voter_id]
        voter_pub = serialization.load_pem_public_key(voter_pem.encode("utf-8"))
        
        # Construct message for signature verification: concatenate eph_pub, nonce and ciphertext
        message = eph_pub_bytes + nonce + ciphertext
        if not crypto_utils.verify_signature(voter_pub, signature, message):
            return 401, {"error": "Invalid signature"}
        
        # Enforce one-vote-per-voter policy if enabled
        if self.one_vote_per_voter:
            for b in self.ballots:
                if b.get("voter_id") == voter_id:
                    audit.audit("server.vote.revote_rejected", {"voter_id": voter_id})
                    return 403, {"error": "Voter has already voted"}

        ballot = {
            "voter_id": voter_id,
            "ephemeral_pub": eph_pub_b64,
            "nonce": nonce_b64,
            "ciphertext": ciphertext_b64,
            "signature": signature_b64,
        }
        
        self.ballots.append(ballot)
        self.save_ballots()
        audit.audit("server.vote.accepted", {"voter_id": voter_id, "count": len(self.ballots)})
        
        return 200, {"message": "Ballot recorded", "count": len(self.ballots)}


class VoteHandler(BaseHTTPRequestHandler):
    server_state = VotingServer()


    def send_json(self, code: int, payload: Dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


    def do_POST(self):
        parsed = urlparse(self.path)
        length_header = self.headers.get("Content-Length")
        
        try:
            length = int(length_header)
            
        except (TypeError, ValueError):
            self.send_json(400, {"error": "Bad Request"})
            return
        
        body = self.rfile.read(length)
        
        if parsed.path == "/open":
            code, payload = self.server_state.handle_open(dict(self.headers))
            self.send_json(code, payload)
            return
        
        if parsed.path == "/close":
            code, payload = self.server_state.handle_close(dict(self.headers))
            self.send_json(code, payload)
            return
        
        if parsed.path == "/vote":
            try:
                data = json.loads(body.decode("utf-8"))
            except json.JSONDecodeError:
                self.send_json(400, {"error": "Bad Request"})
                return
            
            code, payload = self.server_state.handle_vote(data)
            self.send_json(code, payload)
            return
        
        self.send_json(404, {"error": "Not Found"})


    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/status":
            state = {
                "open": self.server_state.election_open,
                "status": "open" if self.server_state.election_open else "closed",
            }
            
            self.send_json(200, state)
            return
        
        if parsed.path == "/public_key":
            code, payload = self.server_state.handle_public_key()
            self.send_json(code, payload)
            return
        
        # For debugging: list ballots (not recommended in production)
        if parsed.path == "/ballots":
            self.send_json(200, {"ballots": self.server_state.ballots})
            return
        
        self.send_json(404, {"error": "Not Found"})


def run_server(host: str = "127.0.0.1", port: int = 5000) -> None:
    httpd = HTTPServer((host, port), VoteHandler)
    print(f"Serving at {host}:{port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down")
        httpd.server_close()


if __name__ == "__main__":
    run_server("127.0.0.1", 5000)