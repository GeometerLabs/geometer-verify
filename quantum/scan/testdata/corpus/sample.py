# Labelled corpus Python fixture exercising hashlib, cryptography, and ssl primitives.
import hashlib
import ssl
from cryptography.hazmat.primitives.asymmetric import ec, rsa

digest = hashlib.md5(b"corpus")
rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
curve = ec.SECP256R1()
legacy_ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)
