"""
This script provides functionality for the registrar to manage voter
enrollment, issue ECC key pairs for ballot signing, and optionally
split the registrar's signing key using Shamir secret sharing 
It maintains a signed list of voter public keys so that the voting 
server can verify each ballot's signature.

Commands:
    init
        Generate a registrar signing key pair (if none exists) and
        create an empty voters database file.

    split-key <n> <threshold> <out_dir>
        Split the registrar private key scalar into n Shamir shares
        with reconstruction threshold. Shares are written to
        `out_dir/share_i.txt` as a JSON files. The original 
        registrar_priv.pem is deleted after splitting.

    rec-key <share_dir_or_file...>
        Reconstruct the registrar private key from at least threshold shares.
        Shares can be supplied as individual file paths or as a directory
        containing share_*.txt files. Writes the reconstructed key to
        registrar_priv.pem and registrar_pub.pem.

    register <count>
        Register count new voters. For each voter, generate an ECC
        keypair, store the private key under voter_keys/, and record
        the public key in voters.json. After registration,
        sign the voter database and update voters_signature.json.

Usage examples:
    python3 registrar.py init
    python3 registrar.py split-key 5 3 shares
    python3 registrar.py rec-key shares/
    python3 registrar.py register 5
"""

import json, sys
from pathlib import Path
from typing import Dict

from cryptography.hazmat.primitives import serialization

import crypto_utils, secret_sharing , audit

# Paths relative to this module
BASE_DIR = Path(__file__).resolve().parent
VOTER_KEYS_DIR = BASE_DIR / "voter_keys"
VOTERS_DB_FILE = BASE_DIR / "voters.json"
VOTERS_SIG_FILE = BASE_DIR / "voters_signature.json"
REG_PRIV_FILE = BASE_DIR / "registrar_priv.pem"
REG_PUB_FILE = BASE_DIR / "registrar_pub.pem"


def ensure_dirs() -> None:
    VOTER_KEYS_DIR.mkdir(exist_ok=True)


def load_or_create_registrar_keys() -> crypto_utils.EllipticCurvePrivateKey:
    # Load the registrar's signing key or create a new one.
    if REG_PRIV_FILE.exists() and REG_PUB_FILE.exists():
        return crypto_utils.load_private_key_pem(str(REG_PRIV_FILE))
    
    priv, pub = crypto_utils.generate_ec_keypair()
    
    crypto_utils.save_private_key_pem(priv, str(REG_PRIV_FILE))
    crypto_utils.save_public_key_pem(pub, str(REG_PUB_FILE))
    audit.audit("registrar.init.generate_key", {"priv_path": REG_PRIV_FILE.name})
    print(f"Generated registrar signing key: {REG_PRIV_FILE.name}")
    
    return priv


def init_registrar() -> None:
    ensure_dirs()
    load_or_create_registrar_keys()
    
    if not VOTERS_DB_FILE.exists():
        VOTERS_DB_FILE.write_text("{}", encoding="utf-8")
        print(f"Created empty voters database {VOTERS_DB_FILE}")
        
    sign_voters_db()


def load_voters() -> Dict[str, str]:
    if VOTERS_DB_FILE.exists():
        return json.loads(VOTERS_DB_FILE.read_text(encoding="utf-8"))
    return {}


def save_voters(voters: Dict[str, str]) -> None:
    VOTERS_DB_FILE.write_text(json.dumps(voters, indent=2), encoding="utf-8")


def sign_voters_db() -> None:
    # Sign the voters database and write signature file.
    priv = load_or_create_registrar_keys()
    voters_json = VOTERS_DB_FILE.read_bytes()
    signature = crypto_utils.sign_message(priv, voters_json)
    
    payload = {
        "signature": signature.hex(),
        "registrar_pub": REG_PUB_FILE.name,
        "voters_db": VOTERS_DB_FILE.name,
    }
    
    VOTERS_SIG_FILE.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    audit.audit("registrar.sign_voters_db", {"voters_count": len(json.loads(voters_json)), "sig_file": VOTERS_SIG_FILE.name})
    
    print(f"Voter database signed and saved to {VOTERS_SIG_FILE}")


def split_registrar_key(n: int, t: int, out_dir: str, delete_original: bool = True) -> None:
    if not REG_PRIV_FILE.exists():
        print(f"Registrar private key {REG_PRIV_FILE} not found. Run init first.")
        return

    ensure_dirs()
    priv = crypto_utils.load_private_key_pem(str(REG_PRIV_FILE))
    secret = crypto_utils.privkey_to_int(priv)

    p = crypto_utils.SECP256R1_ORDER
    shares = secret_sharing.generate_shares(secret, n=n, t=t, p=p)

    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    from datetime import datetime, timezone
    for idx, (i, y) in enumerate(shares, start=1):
        fname = out_path / f"share_{i}.txt"
        payload = {
            "index": i,
            "value": hex(y),
            "created": datetime.now(timezone.utc).isoformat(),
        }
        
        data = json.dumps(payload).encode("utf-8")
        crypto_utils.save_bytes_encrypted_if_requested(str(fname), data, mode=0o600)
        audit.audit("registrar.split.write_share", {"share": fname.name})
        
        print(f"Wrote share {i} -> {fname}")

    if delete_original:
        try:
            REG_PRIV_FILE.unlink()
            print(f"Deleted original registrar private key {REG_PRIV_FILE}")
            audit.audit("registrar.split.deleted_original", {"path": REG_PRIV_FILE.name})
        except Exception as e:
            print(f"Warning: failed to delete {REG_PRIV_FILE}: {e}")


def reconstruct_registrar_key(share_files: list) -> None:
    shares = []
    for sf in share_files:
        data = Path(sf).read_text(encoding="utf-8").strip()
        if not data:
            continue

        try:
            obj = json.loads(data)
            i = int(obj.get("index"))
            val = obj.get("value")
            if isinstance(val, str) and val.startswith("0x"):
                y = int(val, 16)
            else:
                y = int(val)
            shares.append((i, y))
            
            continue
        except Exception:
            print(f"Invalid share file format: {sf}")
            return

    if len(shares) == 0:
        print("No valid shares provided")
        return

    p = crypto_utils.SECP256R1_ORDER
    secret = secret_sharing.reconstruct(shares, p=p)

    # Derive EC private key object and save
    priv = crypto_utils.int_to_privkey(secret)
    pub = priv.public_key()

    crypto_utils.save_private_key_pem(priv, str(REG_PRIV_FILE))
    crypto_utils.save_public_key_pem(pub, str(REG_PUB_FILE))
    audit.audit("registrar.reconstruct_key", {"num_shares": len(shares)})

    print(f"Reconstructed registrar private key and wrote {REG_PRIV_FILE} and {REG_PUB_FILE}")


def register_voters(count: int) -> None:
    # Register a number of new voters.
    ensure_dirs()
    
    voters = load_voters()
    starting_index = len(voters)
    
    for i in range(1, count + 1):
        voter_id = f"voter_{starting_index + i}"
        if voter_id in voters:
            print(f"Skipping existing {voter_id}")
            continue
        
        priv, pub = crypto_utils.generate_ec_keypair()
        
        # Save private key for voter
        key_path = VOTER_KEYS_DIR / f"{voter_id}.pem"
        crypto_utils.save_private_key_pem(priv, str(key_path))
        
        # Save public key PEM as string in DB
        pub_pem = pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")
        
        voters[voter_id] = pub_pem
        print(f"Registered {voter_id}")
        audit.audit("registrar.register.voter", {"voter_id": voter_id})
        
    save_voters(voters)
    sign_voters_db()


def usage() -> None:
    print("Usage:")
    print("  python3 registrar.py init")
    print("  python3 registrar.py register <count>")


def main() -> None:
    if len(sys.argv) < 2:
        usage()
        return
    
    cmd = sys.argv[1]
    if cmd == "init":
        init_registrar()
        
    elif cmd == "split-key":
        # Usage: split-key <n> <t> <out_dir>
        if len(sys.argv) < 5:
            print("Usage: registrar.py split-key <n> <t> <out_dir>")
            return
        
        n = int(sys.argv[2])
        t = int(sys.argv[3])
        out_dir = sys.argv[4]
        split_registrar_key(n, t, out_dir, delete_original=True)
        
    elif cmd == "rec-key":
        # Usage: rec-key <share_dir_or_file>  OR: rec-key <share1> <share2> ...
        if len(sys.argv) < 3:
            print("Usage: registrar.py rec-key <share_dir_or_file>  OR: registrar.py rec-key <share1> <share2> ...")
            return

        # If a single argument is provided and it's a directory, load all share_*.txt
        if len(sys.argv) == 3:
            arg = sys.argv[2]
            p = Path(arg)
            
            if p.is_dir():
                share_files = sorted([str(x) for x in p.iterdir() if x.is_file() and x.name.startswith("share_")])
                if not share_files:
                    print(f"No share files found in directory: {arg}")
                    return
            else:
                share_files = [arg]
        else:
            share_files = sys.argv[2:]

        reconstruct_registrar_key(share_files)
        
    elif cmd == "register":
        if len(sys.argv) != 3:
            print("register requires count argument")
            return
        
        count = int(sys.argv[2])
        register_voters(count)
        
    else:
        usage()


if __name__ == "__main__":
    main()