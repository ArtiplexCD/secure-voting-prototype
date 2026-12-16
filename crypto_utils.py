"""
Cryptographic helpers for keys, signatures, and ECIES.

What this module does:
    - Keys: generate P-256 keys; save/load PEM with optional STORAGE_KEY AES-GCM encryption.
    - Signatures: ECDSA over SHA-256 (sign/verify helpers).
    - Ballot encryption: ECIES (ECDH + HKDF + AES-GCM) encrypt/decrypt helpers.
    - Shamir support: scalar helpers (privkey_to_int/int_to_privkey) and SECP256R1_ORDER constant.

Notes:
    - STORAGE_KEY (hex) enables at-rest encryption for PEM files; defaults to plaintext if unset.
    - ECIES here is non-homomorphic; use homomorphic schemes separately if needed for tallying.
"""

import os
from typing import Tuple

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey, EllipticCurvePublicKey
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import ec as _ec_module
from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM


def generate_ec_keypair() -> Tuple[EllipticCurvePrivateKey, EllipticCurvePublicKey]:
    # Generate a P-256 ECC key pair.
    priv = ec.generate_private_key(ec.SECP256R1())
    return priv, priv.public_key()


def save_private_key_pem(priv: EllipticCurvePrivateKey, path: str) -> None:
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    storage_key = os.getenv("STORAGE_KEY", "")
    if storage_key:
        try:
            key = bytes.fromhex(storage_key)
            aes = _AESGCM(key)
            nonce = os.urandom(12)
            ct = aes.encrypt(nonce, pem, None)
            
            with open(path, "wb") as f:
                f.write(nonce + ct)
            os.chmod(path, 0o600)
            return
        
        except Exception:
            pass # Fallback to plaintext

    with open(path, "wb") as f:
        f.write(pem)
    os.chmod(path, 0o600)


def save_public_key_pem(pub: EllipticCurvePublicKey, path: str) -> None:
    pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    
    storage_key = os.getenv("STORAGE_KEY", "")
    if storage_key:
        try:
            key = bytes.fromhex(storage_key)
            aes = _AESGCM(key)
            nonce = os.urandom(12)
            ct = aes.encrypt(nonce, pem, None)
            
            with open(path, "wb") as f:
                f.write(nonce + ct)
                
            os.chmod(path, 0o644)
            return
        
        except Exception:
            pass

    with open(path, "wb") as f:
        f.write(pem)
    os.chmod(path, 0o644)


def load_private_key_pem(path: str) -> EllipticCurvePrivateKey:
    data = open(path, "rb").read()
    
    try:
        return serialization.load_pem_private_key(data, password=None)
    except Exception:
        # Try decrypting with STORAGE_KEY if present
        storage_key = os.getenv("STORAGE_KEY", "")
        
        if storage_key:
            try:
                key = bytes.fromhex(storage_key)
                aes = _AESGCM(key)
                nonce = data[:12]
                ct = data[12:]
                pt = aes.decrypt(nonce, ct, None)
                
                return serialization.load_pem_private_key(pt, password=None)
            
            except Exception as e:
                raise
        raise


def load_public_key_pem(path: str) -> EllipticCurvePublicKey:
    data = open(path, "rb").read()
    try:
        return serialization.load_pem_public_key(data)
    except Exception:
        storage_key = os.getenv("STORAGE_KEY", "")
        
        if storage_key:
            try:
                key = bytes.fromhex(storage_key)
                aes = _AESGCM(key)
                nonce = data[:12]
                ct = data[12:]
                pt = aes.decrypt(nonce, ct, None)
                
                return serialization.load_pem_public_key(pt)
            except Exception:
                raise
        raise


def save_bytes_encrypted_if_requested(path: str, data: bytes, mode: int = 0o600) -> None:
    storage_key = os.getenv("STORAGE_KEY", "")
    if storage_key:
        key = bytes.fromhex(storage_key)
        aes = _AESGCM(key)
        nonce = os.urandom(12)
        ct = aes.encrypt(nonce, data, None)
        
        with open(path, "wb") as f:
            f.write(nonce + ct)
        os.chmod(path, mode)
        return

    with open(path, "wb") as f:
        f.write(data)
    os.chmod(path, mode)


def sign_message(priv: EllipticCurvePrivateKey, message: bytes) -> bytes:
    return priv.sign(message, ec.ECDSA(hashes.SHA256()))


def verify_signature(pub: EllipticCurvePublicKey, signature: bytes, message: bytes) -> bool:
    try:
        pub.verify(signature, message, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


def derive_shared_key(priv: EllipticCurvePrivateKey, peer_public: EllipticCurvePublicKey) -> bytes:
    shared_secret = priv.exchange(ec.ECDH(), peer_public)
    
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"ECIES",
    )
    return hkdf.derive(shared_secret)


def encrypt_ecies(pub: EllipticCurvePublicKey, plaintext: bytes) -> Tuple[bytes, bytes, bytes]:
    # Ephemeral key
    eph_priv = ec.generate_private_key(ec.SECP256R1())
    eph_pub = eph_priv.public_key()
    shared = derive_shared_key(eph_priv, pub)
    
    # AES‑GCM 
    nonce = os.urandom(12)
    aesgcm = AESGCM(shared)
    ciphertext = aesgcm.encrypt(nonce, plaintext, None)
    
    # Serialize the Ephemeral public key
    eph_pub_bytes = eph_pub.public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    
    return eph_pub_bytes, nonce, ciphertext


def decrypt_ecies(priv: EllipticCurvePrivateKey, eph_pub_bytes: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    eph_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), eph_pub_bytes)
    shared = derive_shared_key(priv, eph_pub)
    aesgcm = AESGCM(shared)
    
    return aesgcm.decrypt(nonce, ciphertext, None)


# Curve order constants and helpers for secret-sharing.
# Order for NIST P-256 / SECP256R1 (decimal/hex constant).
# This is the group order 'n' and should be used as for
# Shamir sharing.
SECP256R1_ORDER = int(
    "0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
    16,
)


def privkey_to_int(priv: EllipticCurvePrivateKey) -> int:
    return priv.private_numbers().private_value


def int_to_privkey(secret_int: int) -> EllipticCurvePrivateKey:
    # Derive an EC private key object from the integer scalar for P-256.
    # Ensure the scalar is in the valid range (1..order-1)
    if not (1 <= secret_int < SECP256R1_ORDER):
        raise ValueError("secret_int out of range for P-256 private key")

    return _ec_module.derive_private_key(secret_int, ec.SECP256R1())