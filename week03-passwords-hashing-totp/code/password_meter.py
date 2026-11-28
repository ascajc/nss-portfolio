"""
Section 1: password strength meter.

Scores a password on length, character variety and a "known bad" list,
and works out an entropy estimate: length x log2(pool size).

Run:  python password_meter.py                 (tests the demo list)
      python password_meter.py "MyOwnTry1!"    (tests your own passwords)
"""

import math
import string
import sys

# A tiny stand-in for a breached-password list. A real system would check
# a list like Have I Been Pwned's, which holds hundreds of millions.
COMMON_PASSWORDS = {
    "password", "123456", "123456789", "qwerty", "abc123", "password1",
    "111111", "letmein", "iloveyou", "admin", "welcome", "monkey",
    "dragon", "football",
}


def pool_size(password):
    """How many different characters each position could be."""
    pool = 0
    if any(c in string.ascii_lowercase for c in password):
        pool += 26
    if any(c in string.ascii_uppercase for c in password):
        pool += 26
    if any(c in string.digits for c in password):
        pool += 10
    if any(c in string.punctuation for c in password):
        pool += len(string.punctuation)  # 32 symbols
    return pool


def entropy_bits(password):
    """The sheet's approximation: length x log2(pool size)."""
    pool = pool_size(password)
    if pool == 0:
        return 0.0
    return len(password) * math.log2(pool)


def analyse_password(password):
    """Return (score out of 6, rating, list of feedback lines, entropy)."""
    feedback = []
    score = 0

    # Known bad passwords score zero, however they look.
    if password.lower() in COMMON_PASSWORDS:
        return 0, "Very weak", ["It is on the common-password list"], entropy_bits(password)

    # Length: the single most important factor (8 weak, 12 good, 16+ excellent).
    if len(password) >= 8:
        score += 1
    else:
        feedback.append("Use at least 8 characters")
    if len(password) >= 12:
        score += 1
    else:
        feedback.append("12 or more characters is much better")

    # One point for each character type.
    checks = [
        (string.ascii_lowercase, "Add lowercase letters"),
        (string.ascii_uppercase, "Add uppercase letters"),
        (string.digits, "Add numbers"),
        (string.punctuation, "Add symbols such as ! @ #"),
    ]
    for characters, tip in checks:
        if any(c in characters for c in password):
            score += 1
        else:
            feedback.append(tip)

    if score <= 2:
        rating = "Weak"
    elif score <= 4:
        rating = "Medium"
    else:
        rating = "Strong"

    if len(password) >= 16:
        feedback.append("Length 16+: excellent")

    return score, rating, feedback, entropy_bits(password)


def show(password):
    score, rating, feedback, bits = analyse_password(password)
    print(f"{password!r:30} score {score}/6  {rating:9}  entropy {bits:5.1f} bits")
    for line in feedback:
        print(f"{'':32}- {line}")


if __name__ == "__main__":
    tests = sys.argv[1:] or [
        "Pass123",                    # the sheet's first comparison
        "MyP@ssw0rd",                 # the sheet's second comparison
        "password",                   # on the bad list
        "CorrectHorseBatteryStaple",  # long passphrase, no digits or symbols
        "asdfghjkl",                  # keyboard pattern
        "Password123!",               # predictable, but the meter likes it
        "t7#Kq9!vRm2$Lx4@",          # random 16 characters
    ]
    print("Password strength meter\n" + "=" * 78)
    for pw in tests:
        show(pw)
