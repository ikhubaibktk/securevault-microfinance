"""Demonstration: key generation, encryption, decryption, and tamper detection."""
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

# Requirement 2 demo: generate a fresh 256-bit key, encrypt, decrypt, then tamper.
key = AESGCM.generate_key(bit_length=256)
nonce = secrets.token_bytes(12)
secret = b"ID 00000-0000001-1, income 85000"
locked = AESGCM(key).encrypt(nonce, secret, None)
print("Key       :", key.hex())
print("Plaintext :", secret.decode())
print("Ciphertext:", locked.hex())
print("Decrypted :", AESGCM(key).decrypt(nonce, locked, None).decode())
# Flip one ciphertext bit: GCM authentication must refuse decryption.
changed = bytes([locked[0] ^ 1]) + locked[1:]
try:
    AESGCM(key).decrypt(nonce, changed, None)
except InvalidTag:
    print("Changed 1 bit -> decryption refused (tampering detected)")
