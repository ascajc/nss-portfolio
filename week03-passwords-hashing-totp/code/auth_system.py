"""
Section 6: the complete authentication system.

register_user: rejects weak passwords, hashes with bcrypt (plus a pepper),
               and sets up a TOTP secret for the user.
authenticate:  checks the password AND the TOTP code, and locks the account
               for 60 seconds after 3 failed tries.

My improvements on the sheet's version:
  1. authenticate also checks the TOTP code (the sheet only checks the password)
  2. lockout after 3 failures, to stop online guessing
  3. a pepper (HMAC-SHA256) before bcrypt, kept outside the "database"
  4. the same error message for a wrong user, password or code, and a dummy
     bcrypt check for unknown users, so an attacker can't find valid usernames
  5. a TOTP code can't be used twice (stops replay within its 30 seconds)

Run:  python auth_system.py   (runs a scripted demo of every case)
"""

import base64
import hashlib
import hmac
import os
import time

import bcrypt
import pyotp

from password_meter import analyse_password

PEPPER = os.environ.get("NSS_PEPPER", "demo-pepper-not-for-real-use").encode()
MIN_SCORE = 5          # out of 6 on the password meter
MAX_FAILURES = 3
LOCKOUT_SECONDS = 60


def peppered(password):
    # HMAC with the pepper, then base64: always 44 bytes, so it fits under
    # bcrypt's 72-byte limit even for very long passwords.
    mac = hmac.new(PEPPER, password.encode(), hashlib.sha256).digest()
    return base64.b64encode(mac)


# Used for unknown usernames, so a wrong name takes as long as a wrong password.
DUMMY_HASH = bcrypt.hashpw(peppered("dummy"), bcrypt.gensalt(rounds=12))


class AuthSystem:
    def __init__(self):
        self.users = {}  # mock database: username -> record

    def register_user(self, username, password):
        if username in self.users:
            return False, "Username already taken"
        score, rating, feedback, _ = analyse_password(password)
        if score < MIN_SCORE:
            return False, f"Password too weak ({rating}, {score}/6): " + "; ".join(feedback)

        self.users[username] = {
            "hash": bcrypt.hashpw(peppered(password), bcrypt.gensalt(rounds=12)),
            "totp_secret": pyotp.random_base32(),
            "failures": 0,
            "locked_until": 0.0,
            "last_totp_step": None,
        }
        return True, "Registered"

    def authenticate(self, username, password, totp_code):
        user = self.users.get(username)
        if user is None:
            bcrypt.checkpw(peppered(password), DUMMY_HASH)  # same work, same timing
            return False, "Login failed"

        now = time.time()
        if now < user["locked_until"]:
            return False, f"Account locked, try again in {int(user['locked_until'] - now)} s"

        totp = pyotp.TOTP(user["totp_secret"])
        password_ok = bcrypt.checkpw(peppered(password), user["hash"])
        step = int(now // 30)
        code_ok = totp.verify(totp_code, valid_window=1) and user["last_totp_step"] != step

        if password_ok and code_ok:
            user["failures"] = 0
            user["last_totp_step"] = step
            return True, "Login successful"

        user["failures"] += 1
        if user["failures"] >= MAX_FAILURES:
            user["locked_until"] = now + LOCKOUT_SECONDS
            user["failures"] = 0
            return False, f"Login failed. Too many attempts: locked for {LOCKOUT_SECONDS} s"
        return False, f"Login failed ({MAX_FAILURES - user['failures']} left before lockout)"


def show(label, result):
    ok, message = result
    print(f"{label:44} -> {'OK  ' if ok else 'FAIL'} {message}")


if __name__ == "__main__":
    system = AuthSystem()
    print("Registration\n" + "=" * 78)
    show("register alice / 'Pass123'", system.register_user("alice", "Pass123"))
    show("register alice / 't7#Kq9!vRm2$Lx4@'", system.register_user("alice", "t7#Kq9!vRm2$Lx4@"))
    show("register alice again", system.register_user("alice", "Another#Pass99x"))

    record = system.users["alice"]
    print(f"\nStored for alice: hash {record['hash'].decode()[:29]}...  (no plaintext stored)")

    # In real life the code comes from alice's phone; here we generate it.
    phone = pyotp.TOTP(record["totp_secret"])

    print("\nLogin\n" + "=" * 78)
    show("right password + right code", system.authenticate("alice", "t7#Kq9!vRm2$Lx4@", phone.now()))
    show("same code used again (replay)", system.authenticate("alice", "t7#Kq9!vRm2$Lx4@", phone.now()))
    show("unknown user 'bob'", system.authenticate("bob", "whatever", "000000"))

    print("\nLockout (a fresh user, carol)\n" + "=" * 78)
    system.register_user("carol", "Blue!Kettle#Rain42")
    carol = pyotp.TOTP(system.users["carol"]["totp_secret"])
    show("wrong password (1st failure)", system.authenticate("carol", "guess1", carol.now()))
    show("right password + wrong code (2nd failure)", system.authenticate("carol", "Blue!Kettle#Rain42", "000000"))
    show("wrong password (3rd failure)", system.authenticate("carol", "guess3", carol.now()))
    show("right password + right code while locked", system.authenticate("carol", "Blue!Kettle#Rain42", carol.now()))
