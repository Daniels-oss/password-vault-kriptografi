from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes

# Parameter KDF terukur sesuai aturan proyek
KDF_ITERATIONS = 600_000
KEY_LENGTH = 32   # 32 bytes = 256-bit (untuk AES-256)
SALT_LENGTH = 16  # 16 bytes = 128-bit salt acak

def generate_salt() -> str:
    """Menghasilkan salt acak kriptografis dalam format hex."""
    return get_random_bytes(SALT_LENGTH).hex()

def derive_key(master_password: str, salt_hex: str, iterations: int = KDF_ITERATIONS) -> bytes:
    """Menurunkan kunci 256-bit dari master password menggunakan PBKDF2-HMAC-SHA256."""
    salt_bytes = bytes.fromhex(salt_hex)
    return PBKDF2(
        password=master_password,
        salt=salt_bytes,
        dkLen=KEY_LENGTH,
        count=iterations,
        hmac_hash_module=SHA256
    )

def encrypt_text(plaintext: str, key: bytes) -> dict:
    """Mengenkripsi teks menggunakan AES-256-GCM dengan nonce acak baru."""
    cipher = AES.new(key, AES.MODE_GCM)  # PyCryptodome otomatis membuat nonce acak 16-byte
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode('utf-8'))
    return {
        "ciphertext": ciphertext.hex(),
        "nonce": cipher.nonce.hex(),
        "tag": tag.hex()
    }

def decrypt_text(ciphertext_hex: str, nonce_hex: str, tag_hex: str, key: bytes) -> str:
    """Mendekripsi dan memverifikasi tag integritas AES-256-GCM."""
    ciphertext = bytes.fromhex(ciphertext_hex)
    nonce = bytes.fromhex(nonce_hex)
    tag = bytes.fromhex(tag_hex)
    
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    # Akan memicu ValueError jika kunci salah atau ciphertext/tag dimodifikasi
    plaintext_bytes = cipher.decrypt_and_verify(ciphertext, tag)
    return plaintext_bytes.decode('utf-8')