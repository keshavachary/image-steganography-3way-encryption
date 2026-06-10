# crypto_utils.py
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

# ---------- RSA KEY MANAGEMENT ----------

def generate_rsa_keypair():
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()  # we let user protect file
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private_pem, public_pem

def load_public_key(public_pem: bytes):
    return serialization.load_pem_public_key(public_pem)

def load_private_key(private_pem: bytes):
    return serialization.load_pem_private_key(private_pem, password=None)

# ---------- SIMPLE SCRAMBLE LAYER ----------

def scramble_bytes(data: bytes, scramble_key: bytes) -> bytes:
    # simple XOR-based stream scramble (for project/demo only)
    stream = _expand_key(scramble_key, len(data))
    return bytes(d ^ s for d, s in zip(data, stream))

def descramble_bytes(data: bytes, scramble_key: bytes) -> bytes:
    # XOR is symmetric
    return scramble_bytes(data, scramble_key)

def _expand_key(key: bytes, length: int) -> bytes:
    stream = bytearray()
    while len(stream) < length:
        for b in key:
            if len(stream) >= length:
                break
            stream.append(b)
    return bytes(stream)

# ---------- 3-WAY ENCRYPTION ----------

def encrypt_3way(plaintext: bytes, receiver_public_pem: bytes):
    # 1) Generate random AES key + scramble key
    aes_key = AESGCM.generate_key(bit_length=256)
    scramble_key = os.urandom(16)

    # 2) Scramble plaintext
    scrambled = scramble_bytes(plaintext, scramble_key)

    # 3) AES-GCM encrypt
    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, scrambled, None)  # tag is baked into ciphertext

    # 4) Make envelope containing aes_key + scramble_key
    envelope = aes_key + scramble_key  # 32 + 16 = 48 bytes

    # 5) RSA encrypt the envelope with receiver's public key
    pub_key = load_public_key(receiver_public_pem)
    rsa_encrypted_envelope = pub_key.encrypt(
        envelope,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    # Ciphertext structure is fine as-is
    return {
        "ciphertext": ciphertext,
        "rsa_envelope": rsa_encrypted_envelope,
        "nonce": nonce,
    }

def decrypt_3way(ciphertext: bytes, rsa_encrypted_envelope: bytes, nonce: bytes, receiver_private_pem: bytes) -> bytes:
    # 1) RSA decrypt envelope
    priv_key = load_private_key(receiver_private_pem)
    envelope = priv_key.decrypt(
        rsa_encrypted_envelope,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    aes_key = envelope[:32]
    scramble_key = envelope[32:]

    # 2) AES decrypt
    aesgcm = AESGCM(aes_key)
    scrambled = aesgcm.decrypt(nonce, ciphertext, None)

    # 3) Descramble
    plaintext = descramble_bytes(scrambled, scramble_key)
    return plaintext
