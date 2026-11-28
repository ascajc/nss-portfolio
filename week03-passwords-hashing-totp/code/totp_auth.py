"""
Section 4: two-factor authentication with TOTP.

Makes a shared secret, saves a QR code (totp_qr.png) for an authenticator
app, then shows the current 6-digit code so you can check it matches the
phone. Type the code from your phone to verify it.

Run:  python totp_auth.py
Safety: the secret is kept in totp_secret.key and the QR in totp_qr.png.
Both are git-ignored. Never screenshot or share the QR: it IS the secret.
"""

import os
import time

import pyotp
import qrcode

SECRET_FILE = "totp_secret.key"
QR_FILE = "totp_qr.png"


class TOTPAuthenticator:
    def __init__(self, account, issuer="NSS Lab 3", secret=None):
        # A random base32 secret, shared once between the server and the phone.
        self.secret = secret or pyotp.random_base32()
        self.account = account
        self.issuer = issuer
        self.totp = pyotp.TOTP(self.secret)  # 6 digits, 30-second steps

    def provisioning_uri(self):
        # otpauth://totp/... holding the secret, account name and issuer.
        return self.totp.provisioning_uri(name=self.account, issuer_name=self.issuer)

    def save_qr(self, path=QR_FILE):
        qrcode.make(self.provisioning_uri()).save(path)
        return path

    def current_code(self):
        return self.totp.now()

    def verify(self, code):
        # valid_window=1 also accepts the code from the step just before or
        # after, in case the phone's clock is a few seconds out.
        return self.totp.verify(code, valid_window=1)


def load_or_create_secret():
    if os.path.exists(SECRET_FILE):
        with open(SECRET_FILE) as f:
            return f.read().strip(), False
    secret = pyotp.random_base32()
    with open(SECRET_FILE, "w") as f:
        f.write(secret)
    return secret, True


if __name__ == "__main__":
    secret, is_new = load_or_create_secret()
    auth = TOTPAuthenticator("wachi@nss-lab", secret=secret)

    if is_new:
        auth.save_qr()
        print(f"New secret made. Open {QR_FILE} and scan it with your authenticator app.")
        print("(Don't screenshot the QR. Delete totp_qr.png when you're done.)\n")
    else:
        print("Using the existing secret (already scanned). Delete totp_secret.key to start over.\n")

    remaining = 30 - int(time.time()) % 30
    print(f"Code on this PC now: {auth.current_code()}  (changes in {remaining} s)")

    while True:
        code = input("\nType the code your phone shows (Enter to quit): ").strip()
        if not code:
            break
        remaining = 30 - int(time.time()) % 30
        print(f"PC code now: {auth.current_code()}  (changes in {remaining} s)")
        print("MATCH: code accepted" if auth.verify(code) else "NO MATCH: code rejected")
