# Week 2, step 1: make the receiver's RSA key pair. Run this once.
# The public key is the "padlock" anyone can use to lock something for the receiver.
# The private key is the only thing that can open it, so it must stay secret.

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

# 2048-bit key with the standard public exponent 65537 (what the lab sheet uses)
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
public_key = private_key.public_key()

# Save the private key. NoEncryption() means it sits on disk unprotected,
# which is fine for a lab but not for real use (see my reflection).
with open("private_key.pem", "wb") as f:
    f.write(private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))

# Save the public key. Sharing this file with the sender stands in for a real key exchange.
with open("public_key.pem", "wb") as f:
    f.write(public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ))

print("Keys saved: private_key.pem, public_key.pem")
