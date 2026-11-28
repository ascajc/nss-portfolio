"""
Section 5 (challenge): simulating a dictionary attack.

Cracks MD5 and SHA-256 hashes of "password" with a small wordlist and times
it, then runs the same list against a bcrypt hash to show the difference.
Only ever run this on hashes you made yourself, on your own machine.

Run:  python dictionary_attack.py
"""

import hashlib
import time

import bcrypt

COMMON_PASSWORDS = [
    "123456", "123456789", "qwerty", "abc123", "111111", "letmein",
    "iloveyou", "admin", "welcome", "monkey", "dragon", "football",
    "sunshine", "princess", "master", "shadow", "baseball", "trustno1",
    "superman", "password",  # the target is last, so every guess is tried
]

ROCKYOU_SIZE = 14_344_391  # words in the leaked RockYou list, a common wordlist


def dictionary_attack(target_hash, hash_type):
    """Hash each word and compare. Returns (password or None, guesses, seconds)."""
    start = time.perf_counter()
    for guesses, word in enumerate(COMMON_PASSWORDS, start=1):
        if hash_type == "md5":
            guess = hashlib.md5(word.encode()).hexdigest()
        elif hash_type == "sha256":
            guess = hashlib.sha256(word.encode()).hexdigest()
        else:
            raise ValueError("hash_type must be 'md5' or 'sha256'")
        if guess == target_hash:
            return word, guesses, time.perf_counter() - start
    return None, len(COMMON_PASSWORDS), time.perf_counter() - start


def bcrypt_attack(target_hash):
    start = time.perf_counter()
    for guesses, word in enumerate(COMMON_PASSWORDS, start=1):
        if bcrypt.checkpw(word.encode(), target_hash):
            return word, guesses, time.perf_counter() - start
    return None, len(COMMON_PASSWORDS), time.perf_counter() - start


def human(seconds):
    for unit, size in (("years", 31_536_000), ("days", 86_400), ("hours", 3_600), ("minutes", 60)):
        if seconds >= size:
            return f"{seconds / size:,.1f} {unit}"
    return f"{seconds:,.2f} seconds"


if __name__ == "__main__":
    print(f"Wordlist: {len(COMMON_PASSWORDS)} common passwords\n" + "=" * 78)

    for hash_type in ("md5", "sha256"):
        func = hashlib.md5 if hash_type == "md5" else hashlib.sha256
        target = func(b"password").hexdigest()
        word, guesses, secs = dictionary_attack(target, hash_type)
        print(f"{hash_type.upper():7} target {target}")
        print(f"        cracked: {word!r} after {guesses} guesses in {secs * 1000:.3f} ms\n")

    target = bcrypt.hashpw(b"password", bcrypt.gensalt(rounds=12))
    print(f"BCRYPT  target {target.decode()}")
    print("        running the same list (this takes a few seconds)...")
    word, guesses, secs = bcrypt_attack(target)
    per_guess = secs / guesses
    print(f"        cracked: {word!r} after {guesses} guesses in {secs * 1000:,.0f} ms")
    print(f"        about {per_guess * 1000:.0f} ms per guess\n")

    print(f"Whole RockYou list ({ROCKYOU_SIZE:,} words) on this PC, one core:")
    _, _, sha_secs = dictionary_attack("0" * 64, "sha256")  # no match: full list
    sha_per_guess = sha_secs / len(COMMON_PASSWORDS)
    print(f"  SHA-256: {human(sha_per_guess * ROCKYOU_SIZE)}")
    print(f"  bcrypt : {human(per_guess * ROCKYOU_SIZE)}  (per user, because each has its own salt)")
    print("  (This is plain Python on one CPU core. A GPU cracker tests billions of")
    print("   SHA-256 guesses a second, so the real gap is far bigger.)")
