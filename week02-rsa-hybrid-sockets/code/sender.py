# Week 2, step 3: the sender (client). Run this AFTER the receiver is waiting.
# Hybrid encryption: AES (fast) locks the message, RSA (slow, small inputs only) locks the AES key.

import os
import pickle
import socket

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HOST = "localhost"
PORT = 65432

with open("public_key.pem", "rb") as f:
    rsa_public = serialization.load_pem_public_key(f.read())

message = b"Hello from Abdulla's secure sender! This is confidential."

# A new random AES-256 key and IV for every message (a "session key", like PGP)
aes_key = os.urandom(32)
iv = os.urandom(16)

# 1) AES locks the message
encryptor = Cipher(algorithms.AES(aes_key), modes.CFB(iv)).encryptor()
encrypted_message = encryptor.update(message) + encryptor.finalize()

# 2) The receiver's RSA public key locks the AES key
encrypted_key = rsa_public.encrypt(
    aes_key,
    padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
)

# 3) Pack the three parts and send them
payload_bytes = pickle.dumps((encrypted_key, iv, encrypted_message))

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
    client.connect((HOST, PORT))
    client.sendall(payload_bytes)

print(f"Encrypted message sent! ({len(payload_bytes)} bytes)")
print("What an eavesdropper sees (first 32 bytes of the message part):", encrypted_message[:32].hex())
