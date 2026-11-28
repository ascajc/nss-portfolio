# Week 3: Password security and 2FA

**Status:** done

## Aim
Build a login system step by step and see why each layer matters: a password strength meter, safe password storage (hashing, salt and pepper), a second factor with TOTP, an attack on weak hashes, and finally one system that puts it all together. This follows lecture 3 on authentication and password security.

## What I did
1. Installed the libraries: `python -m pip install bcrypt pyotp qrcode pillow`.
2. Ran the password meter on seven test passwords ([screenshot 1](screenshots/01-password-meter.png)).
3. Hashed the same password with MD5, SHA-256 and bcrypt, timed each one and split the bcrypt string into its parts ([screenshot 2](screenshots/02-md5-sha256-bcrypt.png)).
4. Ran the salt and pepper demos ([screenshot 3](screenshots/03-salt-and-pepper.png)).
5. Scanned the QR code with an authenticator app on my phone and checked the phone's code against the script's ([screenshot 4](screenshots/04-2fa-codes-match.png)). The QR image itself is not in the repo because it contains the secret.
6. Ran a dictionary attack on MD5, SHA-256 and bcrypt hashes of "password" ([screenshot 5](screenshots/05-dictionary-attack.png)).
7. Ran the complete system: registration, logins, a replayed code and the lockout ([screenshot 6](screenshots/06-auth-system.png)).

| File | What it does |
|---|---|
| [`password_meter.py`](code/password_meter.py) | Scores a password out of 6 (8 and 12 character minimums, plus one point each for lowercase, uppercase, numbers, symbols), checks a bad-password list and estimates entropy |
| [`hashing.py`](code/hashing.py) | MD5, SHA-256 and bcrypt side by side with timings, the bcrypt string's parts, login checks, and work factor vs time |
| [`salt_pepper.py`](code/salt_pepper.py) | No salt vs salt vs salt + pepper, using SHA-256 to show the idea |
| [`totp_auth.py`](code/totp_auth.py) | `TOTPAuthenticator` class: makes the secret and QR code, shows the current code and verifies the code from the phone |
| [`dictionary_attack.py`](code/dictionary_attack.py) | Cracks hashes with a 20-word list and times it, then estimates the full RockYou list for SHA-256 and bcrypt |
| [`auth_system.py`](code/auth_system.py) | The full system: `register_user` and `authenticate`, with my improvements listed below |

### How to run it
```
cd code
python password_meter.py            # or: python password_meter.py "YourTest1!"
python hashing.py
python salt_pepper.py
python totp_auth.py                 # scan totp_qr.png first, then type the phone's code
python dictionary_attack.py
python auth_system.py
```

## How it works
- **Entropy:** the sheet's estimate is length × log2(pool size), where the pool is how many characters each position could be (26 lowercase, +26 uppercase, +10 digits, +32 symbols). Longer passwords gain the most, which is why length is the most important factor.
- **Fast vs slow hashes:** MD5 and SHA-256 are built to be fast, which is right for checking files but wrong for passwords, because an attacker with stolen hashes can test guesses just as fast. bcrypt is slow on purpose. Its work factor is a power of two, so each +1 doubles the time (rounds 10, 12 and 14 took 43.5, 171.2 and 684.4 ms).
- **The bcrypt string:** `$2b$12$` + 22 characters of salt + 31 characters of hash. Everything needed to check a login is in that one string, so you never "unhash": you hash the login attempt with the same salt and compare.
- **Salt:** a random value per user, stored next to the hash. Two users with the same password get different hashes, so a precomputed rainbow table is useless and each user has to be attacked separately.
- **Pepper:** one secret for the whole system, kept outside the database (here an environment variable, `NSS_PEPPER`). I mix it in with HMAC-SHA256 rather than just adding it to the string. Someone who steals only the database can't test a single guess without it.
- **TOTP:** the phone and the server share a secret once (through the QR code). After that both compute HMAC(secret, current 30-second window) and turn it into 6 digits, so they agree without talking to each other. The code changes every 30 seconds.

### My improvements to the complete system
The sheet's `authenticate` only checks the password. Mine also:
1. **Checks the TOTP code**, so a stolen password alone is not enough.
2. **Locks the account for 60 seconds after 3 failures**, which stops online guessing (lecture 3, slide 32).
3. **Adds a pepper before bcrypt.** The HMAC output is always 44 bytes, which also keeps every password under bcrypt's 72-byte input limit.
4. **Gives the same "Login failed" for a wrong username, password or code**, and runs a dummy bcrypt check for unknown users, so an attacker can't use the message or the response time to find which usernames exist.
5. **Rejects a TOTP code that has already been used**, so a code someone sees or intercepts can't be replayed in the same 30 seconds.

## Results
| Test | Result |
|---|---|
| Pass123 vs MyP@ssw0rd | 3/6 Medium vs 5/6 Strong |
| Password123! | 6/6 Strong, even though it's a predictable pattern |
| CorrectHorseBatteryStaple | 4/6 Medium, despite the highest entropy (142.5 bits) |
| Hash time, MD5 / SHA-256 / bcrypt | 0.020 ms / 0.008 ms / 172.7 ms (bcrypt about 22,000× slower) |
| Same password, bcrypt twice | Two different strings (new salt each time) |
| No salt, two users | Identical hashes |
| Right password + guessed pepper | No match |
| Phone code vs PC code | Both `044630`: MATCH |
| Dictionary attack, MD5 / SHA-256 | Cracked in 0.022 ms / 0.017 ms |
| Dictionary attack, bcrypt | Cracked in 3,428 ms, about 171 ms per guess |
| Whole RockYou list (14.3 million words), one core | SHA-256 about 33 seconds, bcrypt about 28.5 days per user |
| Weak password at registration | Rejected with the reasons |
| Right password + right code | Login successful |
| Same code used again | Rejected |
| 3 failures in a row | Locked for 60 s; even the right password and code are refused while locked |

## Challenges and debugging
- **The first TOTP "match" didn't prove anything.** I typed the code shown on the PC instead of the one on my phone. It was still accepted, even though the PC had moved on to a new code, because the script allows the code from the previous 30-second window in case the phone's clock is slightly out. I redid the test with the code from the phone after scanning the QR code. That accepted window is also why I added replay protection to the full system.
- **Typing into a running script.** While the TOTP script was waiting for a code, I typed my next command (`python dictionary_attack.py`). The script read it as a code and rejected it. A script waiting on `input()` has to be ended (Enter on an empty line) before the terminal takes commands again.
- **The bad-password list hid the comparison.** At first "Pass123" was on the common-password list, so it scored 0 and the sheet's comparison with MyP@ssw0rd showed nothing about the scoring. I took it off the list so the meter scores it on its own merits.
- **Keeping the secret out of a public repo.** The QR code and the secret file are both excluded by `.gitignore` (`*qr*.png`, `*totp*.png`, `*.key`). Because of the `*totp*.png` rule I named the screenshot `04-2fa-codes-match.png`, otherwise it would never have been uploaded.

## Reflection
**Fast hashes.** In my test, SHA-256 took 0.017 ms per guess, compared with 171 ms for bcrypt. That makes each SHA-256 guess about 10,000 times faster. If someone stole the hashes, they could test far more guesses in the same time [4]. This is why lecture 3 says to pick the slowest algorithm the system can afford (slide 31), and why bcrypt's work factor matters: raising it from 12 to 14 made each hash four times slower in my test, so it can keep up as hardware gets faster.

**If the database was stolen.** What the attacker could do depends on how the passwords were stored [4].
- No salt: they could hash a guess once and check it against every account. Matching hashes would also reveal which accounts shared a password. My salt demo showed this: two users with the same password had identical hashes.
- A salt per user: they could still test guesses, but they'd have to repeat the work for each account because each user has a different salt.
- Salt and pepper: if the secret pepper stayed outside the stolen database, they'd also need the pepper to check whether a guess was right.

The pepper only helps while it's stored somewhere else. If the attacker gets the app server as well as the database, they get the environment variable too, so in a real system I'd keep it in a secrets manager or an HSM.

**TOTP vs SMS.** My authenticator app generates the code on my phone. Someone who takes over my number through a SIM swap could receive my text codes, but taking over the number alone wouldn't give them my app codes [5]. TOTP still isn't phishing-proof: a fake login page can ask for the code and use it within 30 seconds. My replay check stops the same code being used twice, but only something like a passkey stops phishing completely.

**What the meter misses.** My meter gave Password123! 6/6 even though it follows a predictable pattern. CorrectHorseBatteryStaple scored 4/6 despite being longer. That showed me the score measures how many rules a password passes. It can miss how easily someone could guess a familiar word or phrase. To improve it I would check passwords against a breached-password list such as Have I Been Pwned, and score length more than character types, as NIST SP 800-63B recommends [6].

**Lockout.** Locking the account after three failed attempts limited repeated guesses through the login page. The downside is that three typing mistakes could lock me out, and someone else could deliberately trigger the lockout on my account. It only protects the login page. Someone testing stolen hashes offline never triggers it. A better option would be a delay that grows after each failure, with limits per IP address, so an attacker can't lock out real users so easily. That's also why slow hashing and lockout work together: lockout protects the login page and bcrypt protects the stolen hashes.

## References
Accessed 28/11/2026.
1. Week 3 seminar sheet, *Authentication and Access Control* (NSSec_W03_Sem), and lecture 3 slides on authentication and password security.
2. PyOTP documentation. https://pyauth.github.io/pyotp/
3. M'Raihi, D. et al. (2011) *RFC 6238: TOTP: Time-Based One-Time Password Algorithm*. https://datatracker.ietf.org/doc/html/rfc6238
4. OWASP, *Password Storage Cheat Sheet*. https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
5. OWASP, *Multifactor Authentication Cheat Sheet*. https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
6. NIST (2017) *SP 800-63B: Digital Identity Guidelines, Authentication and Lifecycle Management*. https://pages.nist.gov/800-63-3/sp800-63b.html
