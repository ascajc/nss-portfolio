"""
Section 2: don't store passwords, store hashes.

Hashes the same password with MD5, SHA-256 and bcrypt, times each one,
breaks the bcrypt string into its parts and checks a login attempt.

Run:  python hashing.py
"""

import hashlib
import time

import bcrypt

PASSWORD = "MyP@ssw0rd"


def hash_md5(password):
    # Encode the text to bytes, hash it, return the hex digest.
    return hashlib.md5(password.encode()).hexdigest()


def hash_sha256(password):
    return hashlib.sha256(password.encode()).hexdigest()


def hash_bcrypt(password, rounds=12):
    # gensalt() makes a new random salt; rounds is the work factor (2^12).
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=rounds)).decode()


def verify_bcrypt(attempt, stored_hash):
    # No "unhashing": checkpw reads the salt out of the stored hash,
    # hashes the attempt with that salt and compares the results.
    return bcrypt.checkpw(attempt.encode(), stored_hash.encode())


def timed(func, *args):
    start = time.perf_counter()
    result = func(*args)
    return result, (time.perf_counter() - start) * 1000  # milliseconds


if __name__ == "__main__":
    print(f"Password: {PASSWORD!r}\n" + "=" * 78)

    md5, t_md5 = timed(hash_md5, PASSWORD)
    sha, t_sha = timed(hash_sha256, PASSWORD)
    bc, t_bc = timed(hash_bcrypt, PASSWORD)

    print(f"MD5      ({t_md5:8.3f} ms): {md5}")
    print(f"SHA-256  ({t_sha:8.3f} ms): {sha}")
    print(f"bcrypt   ({t_bc:8.3f} ms): {bc}")

    print(f"\nbcrypt was about {t_bc / max(t_sha, 0.001):,.0f}x slower than SHA-256 here.")

    # $2b$12$ + 22-character salt + 31-character hash
    version, cost, rest = bc.split("$")[1:4]
    print("\nInside the bcrypt string")
    print(f"  version     : ${version}$")
    print(f"  work factor : {cost}  (2^{int(cost)} = {2 ** int(cost):,} rounds)")
    print(f"  salt        : {rest[:22]}")
    print(f"  hash        : {rest[22:]}")

    print("\nSame password hashed with bcrypt again (new salt):")
    print(f"  {hash_bcrypt(PASSWORD)}")

    print("\nLogin checks against the stored bcrypt hash")
    for attempt in [PASSWORD, "MyP@ssw0rd!"]:
        print(f"  {attempt!r:16} -> {'match' if verify_bcrypt(attempt, bc) else 'no match'}")

    print("\nWork factor vs time for one bcrypt hash")
    for rounds in (10, 12, 14):
        _, ms = timed(hash_bcrypt, PASSWORD, rounds)
        print(f"  rounds {rounds}: {ms:8.1f} ms")
