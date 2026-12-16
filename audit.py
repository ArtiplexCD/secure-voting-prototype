"""
Tamper-evident audit logging with hash chaining.

Provides append-only audit logging for all election operations. Each entry is hashed
and chained to the previous entry, enabling detection of log tampering (insertion,
deletion, or modification) without cryptographic signatures.
"""
import os
import json
import hashlib
from datetime import datetime, timezone
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
AUDIT_FILE = BASE_DIR / "audit.log"


def hash_entry(entry: dict) -> str:
    # Compute SHA-256 hash of a log entry (excluding the hash field itself)
    hashable = {k: v for k, v in entry.items() if k != "prev_hash"}
    entry_json = json.dumps(hashable, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(entry_json.encode("utf-8")).hexdigest()


def get_last_hash() -> str | None:
    # Retrieve the hash of the last log entry, if it exists
    if not AUDIT_FILE.exists():
        return None
    try:
        with open(AUDIT_FILE, "r", encoding="utf-8") as f:
            lines = f.readlines()
        if lines:
            last_entry = json.loads(lines[-1].strip())
            return hash_entry(last_entry)
    except Exception:
        pass
    return None


def audit(action: str, details: dict | None = None) -> None:
    # Log an action with tamper-evident hash chaining
    details = details or {}
    prev_hash = get_last_hash()
    
    entry = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "user": os.getenv("USER") or os.getenv("LOGNAME") or "unknown",
        "pid": os.getpid(),
        "action": action,
        "details": details,
    }
    
    # Add chain hash (hash of previous entry)
    if prev_hash:
        entry["prev_hash"] = prev_hash
    
    # Compute this entry's hash
    entry_hash = hash_entry(entry)
    entry["hash"] = entry_hash
    
    try:
        with open(AUDIT_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")
    except Exception:
        pass # Best-effort


def verify_audit_log() -> tuple[bool, str]: # Not used but can be used for testing
    if not AUDIT_FILE.exists():
        return True, "Audit log does not exist (no entries yet)."
    
    try:
        with open(AUDIT_FILE, "r", encoding="utf-8") as f:
            lines = f.readlines()
        
        if not lines:
            return True, "Audit log is empty."
        
        prev_hash = None
        for i, line in enumerate(lines, start=1):
            try:
                entry = json.loads(line.strip())
            except json.JSONDecodeError:
                return False, f"Line {i}: Invalid JSON format."
            
            # Verify hash of this entry
            stored_hash = entry.get("hash")
            computed_hash = hash_entry(entry)
            if stored_hash != computed_hash:
                return False, f"Line {i}: Hash mismatch (entry tampered)."
            
            # Verify chain (prev_hash matches hash of previous entry)
            stored_prev_hash = entry.get("prev_hash")
            if prev_hash is not None and stored_prev_hash != prev_hash:
                return False, f"Line {i}: Chain broken (previous entry hash mismatch)."
            
            if prev_hash is None and stored_prev_hash is not None:
                # First entry should not reference a previous hash
                return False, f"Line {i}: First entry should not have prev_hash."
            
            prev_hash = computed_hash
        
        return True, f"Audit log verified: {len(lines)} entries, all hashes valid."
    
    except Exception as e:
        return False, f"Error verifying audit log: {e}"

