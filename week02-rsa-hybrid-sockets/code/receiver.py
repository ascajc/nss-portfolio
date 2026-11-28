# Week 2, step 2: the receiver (server). Start this FIRST, it waits for the sender.
# It unlocks the AES key with its RSA private key, then unlocks the message with the AES key.

import pickle
import socket

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

HOST = "localhost"
PORT = 65432

with open("private_key.pem", "rb") as f:
    rsa_private = serialization.load_pem_private_key(f.read(), password=None)

# AF_INET = IPv4, SOCK_STREAM = TCP
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
    server.bind((HOST, PORT))
    server.listen()
    print(f"Waiting for connection on {HOST}:{PORT}...")
    conn, addr = server.accept()
    with conn:
        print("Connected by", addr)
        # TCP is a stream, so one send can arrive in pieces.
        # Keep reading until the sender closes the connection (empty chunk).
        payload_bytes = b""
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            payload_bytes += chunk

print(f"Received {len(payload_bytes)} bytes")

# The payload holds three things: the RSA-locked AES key, the IV and the AES-locked message.
# Note: pickle.loads on network data is unsafe (it can run code). The improved version fixes this.
encrypted_key, iv, encrypted_message = pickle.loads(payload_bytes)

# 1) RSA private key opens the AES key (OAEP padding with SHA-256, same as the sender)
aes_key = rsa_private.decrypt(
    encrypted_key,
    padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
)

# 2) AES key + IV open the message (CFB mode)
decryptor = Cipher(algorithms.AES(aes_key), modes.CFB(iv)).decryptor()
message = decryptor.update(encrypted_message) + decryptor.finalize()

print("Decrypted message:", message.decode())
