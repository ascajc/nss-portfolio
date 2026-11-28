# Improved receiver: checks the sender's signature BEFORE decrypting anything.
# If the check fails, the message is rejected: it was changed on the way or didn't come from the sender.

import socket
import struct
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HOST = "localhost"
PORT = 65433

with open("receiver_private.pem", "rb") as f:
    receiver_private = serialization.load_pem_private_key(f.read(), password=None)
with open("sender_public.pem", "rb") as f:
    sender_public = serialization.load_pem_public_key(f.read())


def split_parts(data):
    """Read [4-byte length][bytes] blocks. Plain bytes in, plain bytes out: no code can run."""
    parts, i = [], 0
    while i < len(data):
        (length,) = struct.unpack("!I", data[i:i + 4])
        i += 4
        parts.append(data[i:i + length])
        i += length
    return parts


with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.bind((HOST, PORT))
    server.listen()
    print(f"Waiting for connection on {HOST}:{PORT}...")
    conn, addr = server.accept()
    with conn:
        print("Connected by", addr)
        payload_bytes = b""
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            payload_bytes += chunk

parts = split_parts(payload_bytes)
if len(parts) != 4:
    print(f"REJECTED: expected 4 parts, got {len(parts)}")
    sys.exit(1)
encrypted_key, iv, encrypted_message, signature = parts

# Check the signature first. Only the real sender's private key could have made it.
try:
    sender_public.verify(
        signature,
        encrypted_key + iv + encrypted_message,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
except InvalidSignature:
    print("REJECTED: signature check failed. The message was changed on the way or isn't from the sender.")
    sys.exit(1)

print("Signature OK: the message is from the sender and wasn't changed.")

aes_key = receiver_private.decrypt(
    encrypted_key,
    padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
)
decryptor = Cipher(algorithms.AES(aes_key), modes.CFB(iv)).decryptor()
message = decryptor.update(encrypted_message) + decryptor.finalize()

print("Decrypted message:", message.decode())
