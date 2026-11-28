"""
Section 3: adding salt and pepper.

Three demos with SHA-256 (to show the idea; bcrypt does the salting itself):
  1. no salt        -> same password, same hash every time
  2. salt           -> a new random salt per user, so the hashes differ
  3. salt + pepper  -> a secret kept outside the database is added too

Run:  python salt_pepper.py
The pepper is read from the NSS_PEPPER environment variable, as it would be
in a real app. If it isn't set, a demo value is used and a warning shown.
"""

import hashlib
import hmac
import os
import secrets

PASSWORD = "user123password"

PEPPER = os.environ.get("NSS_PEPPER")
if PEPPER is None:
    print("(NSS_PEPPER not set: using a demo pepper. A real app loads it from config.)\n")
    PEPPER = "demo-pepper-not-for-real-use"


def no_salt(password):
    return hashlib.sha256(password.encode()).hexdigest()


def with_salt(password, salt=None):
    salt = salt or secrets.token_hex(16)  # 16 random bytes, new for each user
    digest = hashlib.sha256((salt + password).encode()).hexdigest()
    return salt, digest  # both are stored in the database


def with_salt_and_pepper(password, salt=None, pepper=PEPPER):
    salt = salt or secrets.token_hex(16)
    # HMAC mixes the pepper in as a key, a safer way than just gluing strings.
    digest = hmac.new(pepper.encode(), (salt + password).encode(), hashlib.sha256).hexdigest()
    return salt, digest  # only salt + digest go in the database, never the pepper


if __name__ == "__main__":
    print(f"Password: {PASSWORD!r}\n" + "=" * 78)

    print("1. No salt (two users with the same password)")
    print(f"   user A: {no_salt(PASSWORD)}")
    print(f"   user B: {no_salt(PASSWORD)}")
    print("   -> identical, so one rainbow-table lookup cracks both\n")

    print("2. Unique salt per user")
    for user in ("A", "B"):
        salt, digest = with_salt(PASSWORD)
        print(f"   user {user}: salt {salt}")
        print(f"           hash {digest}")
    print("   -> different hashes, so precomputed tables are useless\n")

    print("3. Salt + pepper")
    salt, digest = with_salt_and_pepper(PASSWORD)
    print(f"   stored in DB: salt {salt}")
    print(f"                 hash {digest}")
    print("   pepper: not in the DB (environment variable)\n")

    print("Login checks with what's stored")
    _, right = with_salt_and_pepper(PASSWORD, salt)
    _, no_pep = with_salt_and_pepper(PASSWORD, salt, pepper="attacker-guess")
    print(f"   right password + real pepper    -> {'match' if right == digest else 'no match'}")
    print(f"   right password + guessed pepper -> {'match' if no_pep == digest else 'no match'}")
    print("   -> an attacker with only the stolen DB can't even test guesses")
