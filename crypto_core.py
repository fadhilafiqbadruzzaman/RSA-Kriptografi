import os
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from werkzeug.utils import secure_filename

MAX_SIZE_BYTES = 10 * 1024 * 1024
MAGIC = b"RSAFILE01"
LEGACY_MAGIC = b"RSAPDF01"
EXT_ENC = ".rsaenc"
PDF_SIGNATURE = b"%PDF-"

OAEP = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


class RSAFileError(Exception):
    """Kesalahan yang aman ditampilkan langsung kepada pengguna."""


def generate_keys(bits=3072, password=None):
    if bits not in (2048, 3072, 4096):
        raise RSAFileError("Ukuran kunci harus 2048, 3072, atau 4096 bit.")

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    encryption = (
        serialization.BestAvailableEncryption(password.encode("utf-8"))
        if password
        else serialization.NoEncryption()
    )

    private_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )
    public_pem = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return private_pem, public_pem


def _load_public_key(pem):
    try:
        key = serialization.load_pem_public_key(pem)
    except (ValueError, TypeError):
        raise RSAFileError("File kunci publik tidak valid (harus format PEM).")
    if not isinstance(key, rsa.RSAPublicKey):
        raise RSAFileError("Kunci yang dipilih bukan kunci RSA.")
    return key


def _load_private_key(pem, password=None):
    try:
        password_bytes = password.encode("utf-8") if password else None
        key = serialization.load_pem_private_key(pem, password=password_bytes)
    except TypeError:
        if password:
            raise RSAFileError("Kunci privat ini tidak memakai password. Kosongkan kolom password.")
        raise RSAFileError("Kunci privat dilindungi password; password wajib diisi.")
    except ValueError:
        raise RSAFileError("Password salah atau file kunci privat tidak valid.")
    if not isinstance(key, rsa.RSAPrivateKey):
        raise RSAFileError("Kunci yang dipilih bukan kunci RSA.")
    return key


def _check_size(size, label):
    if size == 0:
        raise RSAFileError(f"{label} kosong.")
    if size > MAX_SIZE_BYTES:
        mb = size / (1024 * 1024)
        raise RSAFileError(
            f"{label} berukuran {mb:.2f} MB ({size:,} byte), "
            f"melebihi batas maksimum 10 MB ({MAX_SIZE_BYTES:,} byte)."
        )


def encrypt_file(data, public_pem, original_name="file"):
    _check_size(len(data), "File")
    public_key = _load_public_key(public_pem)

    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    metadata = original_name.encode("utf-8")[:2048]
    ciphertext = AESGCM(aes_key).encrypt(nonce, data, MAGIC + metadata)
    wrapped_key = public_key.encrypt(aes_key, OAEP)

    return (
        MAGIC
        + struct.pack(">H", len(wrapped_key))
        + wrapped_key
        + nonce
        + struct.pack(">I", len(metadata))
        + metadata
        + ciphertext
    )


def decrypt_file(blob, private_pem, password=None):
    _check_size(len(blob), "File terenkripsi")
    private_key = _load_private_key(private_pem, password)

    if blob.startswith(LEGACY_MAGIC):
        pos = len(LEGACY_MAGIC)
        if len(blob) < pos + 2:
            raise RSAFileError("File terenkripsi terpotong atau rusak.")

        (wrapped_len,) = struct.unpack(">H", blob[pos:pos + 2])
        pos += 2
        if len(blob) < pos + wrapped_len + 12 + 16:
            raise RSAFileError("File terenkripsi terpotong atau rusak.")

        wrapped_key = blob[pos:pos + wrapped_len]
        nonce = blob[pos + wrapped_len:pos + wrapped_len + 12]
        ciphertext = blob[pos + wrapped_len + 12:]
        try:
            aes_key = private_key.decrypt(wrapped_key, OAEP)
            data = AESGCM(aes_key).decrypt(nonce, ciphertext, LEGACY_MAGIC)
        except (ValueError, InvalidTag):
            raise RSAFileError("Kunci tidak cocok atau file rusak/modifikasi terdeteksi.")
        if not data.startswith(PDF_SIGNATURE):
            raise RSAFileError("Hasil dekripsi bukan PDF yang valid.")
        return data, "dokumen.pdf"

    if not blob.startswith(MAGIC):
        raise RSAFileError("Format file tidak dikenali (bukan file .rsaenc dari aplikasi ini).")

    pos = len(MAGIC)
    if len(blob) < pos + 2:
        raise RSAFileError("File terenkripsi terpotong atau rusak.")

    (wrapped_len,) = struct.unpack(">H", blob[pos:pos + 2])
    pos += 2
    if len(blob) < pos + wrapped_len + 12 + 4:
        raise RSAFileError("File terenkripsi terpotong atau rusak.")

    wrapped_key = blob[pos:pos + wrapped_len]
    pos += wrapped_len
    nonce = blob[pos:pos + 12]
    pos += 12

    (metadata_len,) = struct.unpack(">I", blob[pos:pos + 4])
    pos += 4
    if metadata_len > 2048 or len(blob) < pos + metadata_len + 16:
        raise RSAFileError("Metadata file rusak atau format tidak dikenali.")

    metadata = blob[pos:pos + metadata_len]
    try:
        original_name = metadata.decode("utf-8")
    except UnicodeDecodeError:
        raise RSAFileError("Nama file asli tidak valid.")
    pos += metadata_len
    ciphertext = blob[pos:]

    try:
        aes_key = private_key.decrypt(wrapped_key, OAEP)
        data = AESGCM(aes_key).decrypt(nonce, ciphertext, MAGIC + metadata)
    except (ValueError, InvalidTag):
        raise RSAFileError("Kunci tidak cocok atau file rusak/modifikasi terdeteksi.")

    original_name = secure_filename(original_name) or "file_terdekripsi"
    return data, original_name


# Kompatibilitas nama fungsi lama.
def encrypt_pdf(pdf, public_pem):
    return encrypt_file(pdf, public_pem, "dokumen.pdf")


def decrypt_pdf(blob, private_pem, password=None):
    data, _ = decrypt_file(blob, private_pem, password)
    return data
