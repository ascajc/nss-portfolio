# Improved version, step 1: make TWO key pairs. Run this once.
# Receiver pair: for confidentiality (sender locks the AES key with receiver_public.pem).
# Sender pair:   for authenticity (sender signs with sender_private.pem, receiver checks with sender_public.pem).

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def make_pair(name):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with open(f"{name}_private.pem", "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ))
    with open(f"{name}_public.pem", "wb") as f:
        f.write(private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ))
    print(f"Saved {name}_private.pem and {name}_public.pem")


make_pair("receiver")
make_pair("sender")
