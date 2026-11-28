# Week 2: RSA hybrid encryption over sockets

**Status:** done (the paired career review from this sheet is covered in [week 1](../week01-cia-and-careers/))

## Aim
Send a confidential message from one Python program to another over a TCP socket, using hybrid encryption: AES encrypts the message and RSA protects the AES key. This is the same idea PGP uses for email (lecture 2).

## What I did
1. Installed the `cryptography` library ([install log](pip-install-log.txt)).
2. Ran `generate_keys.py` to make the receiver's RSA key pair (2048-bit, exponent 65537).
3. Started the sender before the receiver by mistake and got `ConnectionRefusedError` twice ([screenshot 1](screenshots/01-keys-generated-and-sender-first-refused.png)).
4. Started `receiver.py` first so it was listening on `localhost:65432` ([screenshot 2](screenshots/02-receiver-waiting.png)), then ran `sender.py`. The receiver got 355 bytes and decrypted the message ([screenshot 3](screenshots/03-message-sent-and-decrypted.png)).
5. Built an improved version in [`code/improved/`](code/improved/) that adds a sender signature and replaces `pickle`, then tested it with a normal message and a tampered one ([screenshot 4](screenshots/04-signature-ok-and-tamper-rejected.png)).

| File | What it does |
|---|---|
| [`generate_keys.py`](code/generate_keys.py) | Makes the receiver's RSA key pair and saves it as PEM files |
| [`receiver.py`](code/receiver.py) | TCP server: waits, reads the payload, unlocks the AES key with RSA, then the message with AES |
| [`sender.py`](code/sender.py) | TCP client: makes a random AES-256 key and IV, encrypts the message, locks the AES key with the receiver's public key, sends all three |
| [`improved/generate_keys.py`](code/improved/generate_keys.py) | Makes two key pairs: the receiver's (for confidentiality) and the sender's (for signing) |
| [`improved/sender_signed.py`](code/improved/sender_signed.py) | Same encryption, plus an RSA-PSS signature over everything sent. `--tamper` flips one bit after signing |
| [`improved/receiver_signed.py`](code/improved/receiver_signed.py) | Checks the signature before decrypting and rejects the message if it fails |

### How to run it
```
cd code
python generate_keys.py
python receiver.py        # terminal 1, start first
python sender.py          # terminal 2
```
Improved version: `cd code/improved`, run `python generate_keys.py`, then `python receiver_signed.py` in one terminal and `python sender_signed.py` (or `python sender_signed.py --tamper`) in the other.

## How it works
- **Why two kinds of encryption:** RSA is slow and can only encrypt something smaller than its key, so it can't encrypt a whole message efficiently. AES is fast, but both sides need the same key. So the sender makes a one-off AES key (a session key), encrypts the message with it, and then encrypts just that key with the receiver's RSA public key.
- **Which key does what:** the sender uses the receiver's **public** key to lock the AES key. Only the receiver's **private** key can unlock it.
- **Padding and mode:** RSA uses OAEP padding with SHA-256. AES-256 runs in CFB mode with a random 16-byte IV, so the same message encrypts differently each time.
- **Sockets:** `AF_INET` means IPv4 and `SOCK_STREAM` means TCP. The receiver does bind, listen, accept, then reads in a loop until the sender closes the connection, because TCP is a byte stream and one send can arrive in pieces.
- **The signature (improved version):** the sender signs the encrypted key, IV and ciphertext with its own private key (RSA-PSS with SHA-256). The receiver checks it with the sender's public key **before** decrypting anything.
- **Safer framing (improved version):** the basic version packs the payload with `pickle`, and the Python docs warn that unpickling data from an untrusted source can run code [2]. The improved version sends each part as a 4-byte length followed by the bytes, so the receiver only ever reads plain data.

## Results
| Test | Result |
|---|---|
| Sender started before receiver | `ConnectionRefusedError: [WinError 10061]` (twice) |
| Basic version, receiver first | 355 bytes received, message decrypted correctly |
| What an eavesdropper sees | Random-looking bytes, e.g. `b7d88eaf8dee57fa9eb6bfa2c2df2f42...` |
| Improved version, normal | 605 bytes, "Signature OK", message decrypted |
| Improved version, `--tamper` | "REJECTED: signature check failed" |
| Private keys in the repo | None. `.gitignore` excludes `*.pem`, and `git ls-files` shows 0 PEM files |

## Challenges and debugging
I got `ConnectionRefusedError` twice because I started the sender before the receiver. Nothing was listening on the port yet. My reminder is receiver first, sender second.

The yellow CFB warning told me something different. The code could still run, but the library keeps CFB for older systems and discourages it for new projects [1].

## Reflection
**CIA triad.** The basic version protected C, confidentiality, because it encrypted the message. It missed I, integrity, because the receiver had no reliable way to tell whether the message had changed.

**Tamper test.** I flipped one bit in the encrypted message. The version with the integrity check caught it because the check depends on the exact data the sender protected. Changing even one bit meant the check no longer matched.

**Private keys.** I keep the private .pem files out of a public repo because anyone could copy them. With the receiver's private key and a copy of the encrypted traffic from this lab, someone could unlock the session key and use it to read the message.

**Real-life example.** PGP email is the closest match. It uses a fast symmetric key to encrypt the message and protects that key with the recipient's public key. The recipient uses their private key to unlock the session key and read the email.

**Limitations and what I'd do next.**
- The "key exchange" here is just both scripts reading files from the same folder. In real life the sender has to trust that the public key really belongs to the receiver, otherwise a man-in-the-middle could swap in their own key. PGP handles this with the web of trust and TLS uses certificates.
- My signature proves who sent the message and that it wasn't changed, but it doesn't stop someone replaying an old message. Adding a timestamp or a message number inside the signed data would fix that.
- Instead of CFB plus a separate signature, AES-GCM would give confidentiality and integrity in one step. I'd still keep the signature, because GCM alone proves the message wasn't changed but not who sent it.

## References
Accessed 28/11/2026.
1. Python Cryptographic Authority, *cryptography* documentation, Decrepit cryptography. https://cryptography.io/en/latest/hazmat/decrepit/
2. Python Software Foundation, *pickle: Python object serialization* (security warning). https://docs.python.org/3/library/pickle.html
3. Week 2 seminar sheet, *Foundations of Network Security* (NSSec_W02_Sem), and lecture 2 slides on PGP.
