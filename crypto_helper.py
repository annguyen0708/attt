import hashlib
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asymmetric_padding
from cryptography.hazmat.primitives import serialization
from Crypto.Cipher import DES
from Crypto.Util.Padding import pad, unpad

# --- DES CFB Encryption & Decryption ---
def encrypt_des_cfb(plaintext: bytes, key: bytes, iv: bytes) -> bytes:
    """
    Encrypts plaintext using DES in CFB mode.
    Pads plaintext using PKCS7 (block size 8 bytes) to match standard C# behavior.
    """
    padded_data = pad(plaintext, 8)
    cipher = DES.new(key, DES.MODE_CFB, iv=iv, segment_size=64)
    return cipher.encrypt(padded_data)

def decrypt_des_cfb(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    """
    Decrypts ciphertext using DES in CFB mode and unpads PKCS7.
    """
    cipher = DES.new(key, DES.MODE_CFB, iv=iv, segment_size=64)
    decrypted_padded = cipher.decrypt(ciphertext)
    return unpad(decrypted_padded, 8)

# --- SHA-256 Hashing ---
def compute_sha256(data: bytes) -> bytes:
    """
    Computes the SHA-256 hash of a byte string.
    """
    return hashlib.sha256(data).digest()

# --- RSA Key Generation & Management ---
def generate_rsa_keypair() -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    """
    Generates a 2048-bit RSA private/public key pair.
    """
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    public_key = private_key.public_key()
    return private_key, public_key

def export_private_key_pem(private_key: rsa.RSAPrivateKey) -> str:
    """
    Exports a private RSA key as a PEM string (PKCS#8).
    """
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    )
    return pem.decode('utf-8')

def export_public_key_pem(public_key: rsa.RSAPublicKey) -> str:
    """
    Exports a public RSA key as a PEM string (SubjectPublicKeyInfo).
    """
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return pem.decode('utf-8')

# --- RSA Encryption & Decryption (OAEP SHA-256) ---
def encrypt_rsa_oaep(data: bytes, public_key: rsa.RSAPublicKey) -> bytes:
    """
    Encrypts data using RSA with OAEP padding (MGF1 SHA-256, SHA-256).
    """
    return public_key.encrypt(
        data,
        asymmetric_padding.OAEP(
            mgf=asymmetric_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

def decrypt_rsa_oaep(encrypted_data: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
    """
    Decrypts data using RSA with OAEP padding (MGF1 SHA-256, SHA-256).
    """
    return private_key.decrypt(
        encrypted_data,
        asymmetric_padding.OAEP(
            mgf=asymmetric_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

# --- RSA Digital Signatures (PKCS#1 v1.5 SHA-256) ---
def sign_data_rsa_pkcs1(data: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
    """
    Signs data using RSA PKCS#1 v1.5 with SHA-256.
    """
    return private_key.sign(
        data,
        asymmetric_padding.PKCS1v15(),
        hashes.SHA256()
    )

def verify_signature_rsa_pkcs1(data: bytes, signature: bytes, public_key: rsa.RSAPublicKey) -> bool:
    """
    Verifies an RSA PKCS#1 v1.5 signature on data using public key and SHA-256.
    """
    try:
        public_key.verify(
            signature,
            data,
            asymmetric_padding.PKCS1v15(),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False
