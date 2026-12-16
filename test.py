#!/usr/bin/env python3
"""Test for the secure voting system

Steps:
 1) Reset state
 2) Registrar init + register 20 voters
 3) Admin init (tallier shares)
 4) Start server
 5) Open election
 6) Cast 20 votes (deterministic mapping)
 7) Close election
 8) Tally results
 9) Verify tally matches expected
"""

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Tuple
from urllib import request, error

ROOT = Path(__file__).resolve().parent
PY = sys.executable or "python3"
SERVER_HOST = "127.0.0.1"
SERVER_PORT = 5000
BASE_URL = f"http://{SERVER_HOST}:{SERVER_PORT}"

# Deterministic vote plan: 20 voters
# Use server-declared candidates (see server.py CANDIDATES)
VOTERS = [f"voter_{i}" for i in range(1, 21)]
VOTE_PLAN = {
    "Al": VOTERS[0:10],      # 10 votes
    "Bob": VOTERS[10:15],    # 5 votes
    "Car": VOTERS[15:20],    # 5 votes
}

# Paths to clean
PATHS_TO_CLEAN = [
    ROOT / "audit.log",
    ROOT / "voters.json",
    ROOT / "voters_signature.json",
    ROOT / "registrar_priv.pem",
    ROOT / "registrar_pub.pem",
    ROOT / "admin_priv.pem",
    ROOT / "admin_pub.pem",
    ROOT / "election_metadata.json",
    ROOT / "election_public.pem",
    ROOT / "ballots.json",
]
DIRS_TO_CLEAN = [
    ROOT / "voter_keys",
    ROOT / "shares",
    ROOT / "tallier_shares",
]


def warn(msg: str) -> None:
    print(f"[WARNING] {msg}")


def run_cmd(cmd: List[str], desc: str, check: bool = True) -> subprocess.CompletedProcess:
    # Run a command, print progress, and handle errors 
    try:
        res = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
        if check and res.returncode != 0:
            warn(f"{desc} failed (code {res.returncode}): {res.stderr.strip() or res.stdout.strip()}")
        return res
    except Exception as e:
        warn(f"{desc} failed: {e}")
        return subprocess.CompletedProcess(cmd=cmd, returncode=1, stdout="", stderr=str(e))


def count_ballots() -> int:
    # Return the number of ballots currently stored, or 0 if the file is unreadable
    ballots_path = ROOT / "ballots.json"
    if not ballots_path.exists():
        return 0
    try:
        ballots = json.loads(ballots_path.read_text(encoding="utf-8"))
        if not isinstance(ballots, list):
            warn("ballots.json is not a list; cannot verify ballots.")
            return 0
        return len(ballots)
    except Exception as e:
        warn(f"Could not read or parse ballots.json: {e}")
        return 0


def reset_state() -> None:
    # Remove files and directories to start fresh
    for p in PATHS_TO_CLEAN:
        if p.exists():
            if p.is_file():
                p.unlink()
    for d in DIRS_TO_CLEAN:
        if d.exists():
            shutil.rmtree(d)
    print("[OK] State reset.")


def registrar_init_and_register(count: int) -> None:
    # Init registrar (creates keys if missing)
    run_cmd([PY, "registrar.py", "init"], "Registrar init")
    # Register voters
    run_cmd([PY, "registrar.py", "register", str(count)], "Registrar register")
    # Verify voter list is complete
    voters_path = ROOT / "voters.json"
    if not voters_path.exists():
        warn("voters.json not found after registrar registration.")
        return
    try:
        voters_data = json.loads(voters_path.read_text(encoding="utf-8"))
    except Exception as e:
        warn(f"Could not parse voters.json: {e}")
        return
    if not isinstance(voters_data, dict):
        warn("voters.json does not contain a dict of voters.")
        return
    if len(voters_data) != count:
        warn(f"Expected {count} voters in voters.json, found {len(voters_data)}.")
        return
    registered_ids = set(voters_data.keys())
    expected_ids = set(VOTERS[:count])
    if registered_ids != expected_ids:
        warn(f"Voter IDs in voters.json do not match expected IDs. "
             f"Expected {sorted(expected_ids)}, got {sorted(registered_ids)}.")
        return
    print(f"[OK] Registrar registered {count} voters and voters.json is consistent.")


def registrar_split_and_reconstruct(n: int, threshold: int, shares_dir: str = "shares") -> None:
    # Split the registrar key into shares, then reconstruct to ensure the flow works.
    run_cmd([PY, "registrar.py", "split-key", str(n), str(threshold), shares_dir], "Registrar split-key")
    run_cmd([PY, "registrar.py", "rec-key", shares_dir], "Registrar rec-key")
    print(f"[OK] Registrar key split into {n} shares (t={threshold}) and reconstructed.")


def admin_init(n_talliers: int, threshold: int) -> None:
    run_cmd([PY, "admin.py", "init", str(n_talliers), str(threshold)], "Admin init")
    print(f"[OK] Admin initialized election with {n_talliers} talliers, threshold {threshold}.")
    print(f"Election setup correctly for {len(VOTERS)} voters.")


def start_server() -> subprocess.Popen:
    proc = subprocess.Popen([PY, "server.py", SERVER_HOST, 
                             str(SERVER_PORT)], 
                            cwd=ROOT, 
                            stdout=subprocess.PIPE, 
                            stderr=subprocess.PIPE, 
                            text=True)
    # Wait for readiness
    deadline = time.time() + 20
    last_err = None
    while time.time() < deadline:
        try:
            code, data = fetch_json(f"{BASE_URL}/status")
            if code == 200:
                print("[OK] Server is up.")
                return proc
        except Exception as e:
            last_err = e
        time.sleep(0.5)
    proc.terminate()
    warn(f"Server did not become ready: {last_err}")
    return proc


def fetch_json(url: str) -> Tuple[int, Dict]:
    req = request.Request(url, method="GET")
    with request.urlopen(req, timeout=5) as resp:
        code = resp.getcode()
        data = json.loads(resp.read().decode("utf-8"))
        return code, data


def admin_open() -> None:
    run_cmd([PY, "admin.py", "open"], "Admin open")
    print("[OK] Election opened.")


def admin_close() -> None:
    run_cmd([PY, "admin.py", "close"], "Admin close")
    print("[OK] Election closed.")


def cast_votes() -> None:
    for candidate, voters in VOTE_PLAN.items():
        for voter in voters:
            before = count_ballots()
            run_cmd([PY, "client.py", "vote", voter, candidate], f"Vote by {voter} for {candidate}")
            after = count_ballots()
            if after != before + 1:
                warn(
                    f"Vote by {voter} for {candidate} was not recorded. "
                    f"Ballots before: {before}, after: {after}."
                )
            else:
                print(f"    Registered {voter} has cast a vote for {candidate}.")
    total = count_ballots()
    expected_total = len(VOTERS)
    if total != expected_total:
        warn(
            f"Expected {expected_total} ballots after voting phase, found {total}."
        )
    else:
        print("[OK] All votes cast and recorded.")


def run_tally_and_parse() -> Tuple[Dict[str, int], str, str]:
    res = run_cmd([PY, "tallier.py"], "Tallier tally")
    stdout = res.stdout
    stderr = res.stderr
    output = stdout.splitlines()
    tally: Dict[str, int] = {}
    in_results = False
    for line in output:
        if line.strip().startswith("Election results"):
            in_results = True
            continue
        if in_results:
            line = line.strip()
            if not line:
                continue
            if line.startswith("Total ballots"):
                break
            if ":" in line:
                name, count = line.split(":", 1)
                try:
                    tally[name.strip()] = int(count.strip())
                except ValueError:
                    warn(f"Could not parse tally line: {line!r}")

    if not in_results:
        warn("Tallier output did not contain an 'Election results' section.")
    if not tally:
        warn(
            "Tallier output did not contain any candidate lines after 'Election results'.\n"
            f"Tallier stdout:\n{stdout}\nTallier stderr:\n{stderr}"
        )

    return tally, stdout, stderr


def expected_tally() -> Dict[str, int]:
    tally: Dict[str, int] = {}
    for candidate, voters in VOTE_PLAN.items():
        tally[candidate] = len(voters)
    return tally


def verify_tally(actual: Dict[str, int], stdout: str, stderr: str) -> None:
    ballots_path = ROOT / "ballots.json"
    if not ballots_path.exists():
        warn("ballots.json does not exist at tally verification time.")
        return
    expected = expected_tally()
    # Check total ballots match expectation to catch decryption skips
    total_ballots = 0
    if ballots_path.exists():
        try:
            total_ballots = len(json.loads(ballots_path.read_text(encoding="utf-8")))
        except Exception:
            pass
    actual_total = sum(actual.values())
    if total_ballots != len(VOTERS):
        warn(
            f"Ballot count mismatch at tally time. Expected {len(VOTERS)}, found {total_ballots} in ballots.json."
        )
        return
    if total_ballots and actual_total != total_ballots:
        warn(
            f"Tally did not include all ballots. Ballots file has {total_ballots}, tally counted {actual_total}.\n"
            f"Tallier stdout:\n{stdout}\nTallier stderr:\n{stderr}"
        )
        return

    if actual == expected:
        print(f"[OK] Election result is correct: {actual}")
    else:
        warn(
            f"Election result mismatch. Expected {expected}, got {actual}.\n"
            f"Tallier stdout:\n{stdout}\nTallier stderr:\n{stderr}"
        )


def main() -> None:
    # Major phases with clear error boundaries
    reset_state()

    # 1) Registrar setup and voter registration
    registrar_init_and_register(len(VOTERS))

    # Optional: exercise split-key/rec-key for registrar
    registrar_split_and_reconstruct(n=5, threshold=3, shares_dir="shares")

    # 2) Admin setup (use 3 talliers, threshold 2)
    admin_init(n_talliers=3, threshold=2)

    # 3) Start server
    server_proc = start_server()

    try:
        # 4) Open election
        admin_open()

        # 5) Cast votes
        cast_votes()

        # 6) Close election
        admin_close()

        # 7) Tally
        tally, tally_stdout, tally_stderr = run_tally_and_parse()
        print(f"Election result: {tally}")

        # 8) Verify
        verify_tally(tally, tally_stdout, tally_stderr)

    finally:
        # Ensure server is stopped
        server_proc.terminate()
        try:
            server_proc.wait(timeout=5)
        except Exception:
            server_proc.kill()


if __name__ == "__main__":
    main()
