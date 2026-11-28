# Improved sender: same hybrid encryption as the lab, plus two fixes.
# Fix 1: the sender SIGNS what it sends, so the receiver can tell who sent it and that nothing changed.
# Fix 2: no pickle. Each part is sent as [4-byte length][bytes], which the receiver can read safely.
# Run with --tamper to act like an attacker who changes one bit on the way.

import os
import socket
import struct
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HOST = "localhost"
PORT = 65433  # different port from the basic version so both can be tested
TAMPER = "--tamper" in sys.argv

with open("receiver_public.pem", "rb") as f:
    receiver_public = serialization.load_pem_public_key(f.read())
with open("sender_private.pem", "rb") as f:
    sender_private = serialization.load_pem_private_key(f.read(), password=None)

message = b"Hello from Abdulla's signed sender! Confidential AND checked."

aes_key = os.urandom(32)
iv = os.urandom(16)

encryptor = Cipher(algorithms.AES(aes_key), modes.CFB(iv)).encryptor()
encrypted_message = encryptor.update(message) + encryptor.finalize()

encrypted_key = receiver_public.encrypt(
    aes_key,
    padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
)

# Sign everything the receiver will rely on, with the SENDER's private key (RSA-PSS + SHA-256)
signed_part = encrypted_key + iv + encrypted_message
signature = sender_private.sign(
    signed_part,
    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
    hashes.SHA256(),
)

if TAMPER:
    # Flip one bit of the encrypted message AFTER signing, like a man-in-the-middle would
    encrypted_message = bytes([encrypted_message[0] ^ 0x01]) + encrypted_message[1:]
    print("TAMPER MODE: flipped one bit of the encrypted message after signing")

# Length-prefixed framing: 4 parts, each as [length][bytes]
payload_bytes = b"".join(
    struct.pack("!I", len(part)) + part
    for part in (encrypted_key, iv, encrypted_message, signature)
)

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
    client.connect((HOST, PORT))
    client.sendall(payload_bytes)

print(f"Signed, encrypted message sent! ({len(payload_bytes)} bytes)")
